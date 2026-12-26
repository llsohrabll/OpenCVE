"""Parameterized PostgreSQL report. Keep only group counts and one record page in Python."""
from collections import Counter, defaultdict
from datetime import timedelta

from django.db import connection

from cves.constants import PRODUCT_SEPARATOR as SEP
from dashboards.insights import VERSIONS, KEV_DAY, EPSS_BOUNDS


class Report:
    def __init__(self, wide, exact, user, features, options, start, end, field, all_ages):
        assert field in ("created_at","updated_at")
        date = "c."+field
        period = "TRUE" if all_ages else f"{date} BETWEEN %(start)s AND %(end)s"
        previous = "FALSE" if all_ages else f"{date} >= %(prior)s AND {date} < %(prior_end)s"
        scope = "added IS NOT NULL" if all_ages else f"({period} OR {previous} OR added BETWEEN %(lo)s AND %(hi)s)"
        params = dict(bounds=list(EPSS_BOUNDS),wide=sorted(wide), exact=sorted(exact), sep=SEP, keys=sorted(wide|exact),
                      user=user.pk, features=sorted(features), start=start, end=end,
                      lo=start.date().isoformat(), hi=end.date().isoformat(),
                      prior=start-(end-start), prior_end=start, width=1 if (end-start).days<7 else 7,
                      tag=options.get("tag"), av=options.get("av"), pr=options.get("pr"))
        tag = "AND %(tag)s = ANY(labels)" if params["tag"] else ""
        kev = "AND added IS NOT NULL" if options.get("kev")=="yes" else ""
        # Only constants and allowlisted expressions enter SQL. User, scope and tag values are bound.
        scores = ",".join(f"({i},'{v}',metrics #>> '{{{k},data,score}}',metrics #>> '{{{k},data,vector}}')"
                          for i,(k,v) in enumerate(VERSIONS))
        def dimension(key, valid, param):
            return f"""AND coalesce((SELECT CASE WHEN count(*)=1 AND max(m[1]) ~ '^[{valid}]$'
                 THEN max(m[1]) END FROM regexp_matches(vector,'(?:^|/){key}:([^/]+)','g') m),'?') = %({param})s""" if params[param] else ""
        self.fast = not any(params.get(k) for k in ("tag","av","pr"))
        self.period = period
        self.date = date
        self.params = params
        self.sql = f"""
        WITH candidates AS (
          SELECT id, cve_id, {date} AS stamp, vendors, metrics, added, {period} AS current_period,
                 {previous} AS prior_period
          FROM opencve_cves c CROSS JOIN LATERAL (SELECT {KEV_DAY} AS added) a
          WHERE vendors ?| %(keys)s::text[] AND {scope} {kev} /* page */
        ), scored AS MATERIALIZED (
          SELECT id, cve_id, stamp, added, current_period, prior_period, score, version,
                 CASE WHEN score>=9 THEN 'Critical' WHEN score>=7 THEN 'High' WHEN score>=4 THEN 'Medium'
                 WHEN score>0 THEN 'Low' WHEN score=0 THEN 'None' ELSE 'Unscored' END AS severity,
                 CASE WHEN prob BETWEEN 0 AND 1 AND score IS NOT NULL
                      THEN least(9,floor(round(score,1)))::int::text || '-' ||
                           (width_bucket(prob,%(bounds)s::numeric[])-1)::text END AS point,
                 ((stamp AT TIME ZONE 'UTC')::date - %(lo)s::date)/%(width)s AS bucket,
                 ARRAY(SELECT DISTINCT k FROM jsonb_array_elements_text(vendors) AS k
                       WHERE position(%(sep)s in k)>0 AND (k = ANY(%(exact)s::text[])
                        OR split_part(k,%(sep)s,1) = ANY(%(wide)s::text[]))) AS pairs,
                 ARRAY(SELECT DISTINCT v FROM jsonb_array_elements_text(vendors) AS v
                       WHERE v = ANY(%(wide)s::text[])) AS firms, labels
          FROM candidates
          LEFT JOIN LATERAL (
            SELECT raw::numeric AS score, v AS version, vector
            FROM (VALUES {scores}) vals(i,v,raw,vector)
            WHERE CASE WHEN raw ~ '^[0-9]{{1,2}}([.][0-9]+)?$' THEN raw::numeric <= 10 END
            ORDER BY i LIMIT 1
          ) score_row ON true
          CROSS JOIN LATERAL (
            SELECT CASE WHEN metrics #>> '{{epss,data,score}}' ~ '^[0-9]+([.][0-9]+)?$'
                   THEN (metrics #>> '{{epss,data,score}}')::numeric END AS prob,
            ARRAY(SELECT DISTINCT t FROM opencve_cves_tags ct,jsonb_array_elements_text(ct.tags) AS t
                  WHERE ct.user_id=%(user)s AND ct.cve_id=candidates.id AND t=ANY(%(features)s::text[])) AS labels
          ) more
          WHERE TRUE {tag} {dimension('AV','NALP','av')} {dimension('PR','NLH','pr')}
        ), report AS MATERIALIZED (
          SELECT *, ARRAY(SELECT unnest(firms) UNION SELECT split_part(p,%(sep)s,1) FROM unnest(pairs) p) AS names,
                 CASE WHEN cardinality(labels)>0 THEN labels ELSE ARRAY['untagged'] END AS tags
          FROM scored
        )
        """

    def query(self, sql, first_page="", **params):
        with connection.cursor() as cur:
            cur.execute(self.sql.replace("/* page */",first_page) + sql, {**self.params, **params})
            return cur.fetchall()

    def counts(self):
        rows = self.query("""
            SELECT grp,k,count(*) FROM report r CROSS JOIN LATERAL (
              SELECT * FROM (VALUES ('severity',severity), ('period',bucket::text), ('point',point),
                            ('kev',CASE WHEN added IS NOT NULL THEN 'yes' END)) a
              UNION ALL SELECT 'vendors',unnest(names)
              UNION ALL SELECT 'heat',severity || '|' || v FROM unnest(names) v
              UNION ALL SELECT 'features',unnest(tags)
            ) item(grp,k)
            WHERE current_period AND k IS NOT NULL GROUP BY grp,k
            UNION ALL SELECT 'product', p, count(*) FROM report,unnest(pairs) p WHERE current_period GROUP BY p
            UNION ALL SELECT 'baseline', p, count(*) FROM report,unnest(pairs) p WHERE prior_period GROUP BY p
            UNION ALL SELECT 'prior','all',count(*) FROM report WHERE prior_period
            UNION ALL SELECT 'added', added, count(*) FROM report
              WHERE added BETWEEN %(lo)s AND %(hi)s GROUP BY added
        """)
        groups = defaultdict(Counter)
        for group,key,n in rows:
            groups[group][key] = n
        return groups

    def records(self, kind, key, page, order):
        clauses = {
            "": "TRUE", "severity":"severity=%(key)s","features":"%(key)s=ANY(tags)",
            "vendors":"%(key)s=ANY(names)", "product":"%(key)s=ANY(pairs)",
            "period":"bucket::text=%(key)s", "point":"point=%(key)s",
            "heat":"severity=%(severity)s AND %(vendor)s=ANY(names)",
        }
        where = "added BETWEEN %(a)s AND %(b)s" if kind=="added" else "current_period AND "+clauses[kind]
        a,_,b = key.partition("|")
        by = "added" if kind=="added" or order=="added" else "stamp"
        offset=20*(page-1)
        first_page=""
        if not kind and self.fast:
            stamp="added" if by=="added" else self.date
            first_page=f" AND {self.period} ORDER BY {stamp} DESC, cve_id LIMIT 20 OFFSET %(skip)s"
        return self.query(f"""
            SELECT cve_id,stamp,names,score,version,severity,added
            FROM report WHERE {where}
            ORDER BY {by} DESC, cve_id LIMIT 20 OFFSET %(offset)s
        """,key=key,severity=a,vendor=b,a=a,b=b,offset=0 if first_page else offset,skip=offset,first_page=first_page)
