# Public feed and CVE research

[Handbook](README.md) · [Workspace and subscriptions](workspace.md) · [Asset triage](triage.md) · [Reports](reports.md)

Start on **Vulnerability feed** to see what was published recently. Open **CVE catalog** to look across all stored years or build a precise query. Use **Activity** after signing in to follow revisions to older CVEs.

| I want to… | Open | First action |
| --- | --- | --- |
| Review the last shift | `/overview/` | Choose **Custom → Rolling** and enter the shift length. |
| Find Windows Server records with a network attack vector | `/overview/?scope=winserver&av=N` | Check the selected range and open a CVE to confirm the affected release. |
| Search the stored catalog without signing in | `/cve/?catalog=1` | Try `vendor:cisco AND kev:true`. A bare `/cve/` opens the feed for guests. |
| Investigate one CVE | `/cve/<CVE-ID>` | Use the complete uppercase identifier from the catalog. |
| Find the right subscription key | `/vendors/` | Follow the product count next to the vendor. |
| Review a weakness | `/weaknesses/` | Search for a name or an ID such as `CWE-79`. |
| Compare publication years | `/statistics` | Compare yearly counts and cumulative totals. |
| Correct a missing ecosystem mapping | `/admin/classification/` | A site superuser can preview the public vendor and product pair. |

Paths in this guide are relative to your OpenCVE address. Use public identifiers in search fields. Search terms appear in the URL and can remain in browser history. Keep asset names, private notes and credentials out of these fields.

## Review a shift on the public feed

![Vulnerability feed with time controls, publication timeline, matching CVEs and the record inspector](images/overview.png)

1. Open `/overview/`. The public sidebar shows **Workspace**, **Ecosystems** and the Nightwatch version. Scroll below the records for ecosystem charts, period comparisons and vendor insights. If you are signed in, **Workspace** takes you back to your personal dashboard. The sun or moon control toggles dark mode.
2. Select **24h**, **7d** or **30d**. The feed opens on **24h** with one interval per hour. **Reset to 24 hours** returns a custom range to the default and keeps your active filters. For a 12-hour handover, choose **Custom → Rolling → 12h → Apply range**.
3. In **Filter CVEs…**, choose a suggestion or type a product and press Enter. On a narrow screen, expand **Filter feed** first.
4. Open **Advanced filters**, select **Network** under **Attack vector** and **None** under **Privileges required**, then **Apply**. The feed now requires both CVSS fields. Unknown values drop out of this selection.
5. Inspect a peak on the line chart or switch to bars for a severity breakdown. Use the left and right arrow keys on the timeline to move between intervals. On touch screens, inspect the interval and choose **View CVEs**.
6. In the records list, read **Vendor / Product** and **Summary** to decide whether a CVE concerns you, then select a row and inspect **Record details**. Follow **Open record** to read the full advisory evidence. Use the browser’s Back command to return to the same selection.

**To start over**, use **All** or **Clear** in the records list to remove the chart selection. **Clear filter** removes the scope or text filter. Use **Edit filters** to restore **All vectors** and **All privileges**. For a complete reset, open `/overview/` without parameters.

### Time ranges, cutoffs and comparisons

| Control | Included publications | Chart intervals |
| --- | --- | --- |
| **24h** | Previous 24 hours | 1 hour |
| **7d** | Previous 168 hours | 2 hours |
| **30d** | Previous 720 hours | 24 hours |
| **Custom → Rolling** | Positive whole hours, days or weeks from 1 hour through 90 days | Chosen automatically to fit the window |
| **Custom → Date range** | Both UTC calendar dates, within the most recent 90 days | Chosen automatically, with today ending at the current cutoff |

The feed rounds its UTC cutoff down to a five-minute boundary. A request at 14:37 UTC counts publications up to, but excluding, 14:35. A 24-hour window starts at 14:35 the previous day, including records exactly at that start. To review a complete calendar day, set both **Start date** and **End date** to that day.

For a 36-hour bookmark, use `/overview/?period=custom&amount=36&unit=hours`. A rolling bookmark advances when reopened. A calendar bookmark eventually ages out of the 90-day range. For older periods use the catalog date fields.

The percentage beside the publication count compares the selection with the immediately preceding window of the same length, keeping the scope and vector filters. For example, 12 publications following 8 means +50%. **New** means the previous window had zero and the current window has at least one. Compare retained history with the baseline dates shown under **Trending products** before interpreting a spike on a fresh or shortened database.

### Choose the correct search box

| Control | What it searches | Example |
| --- | --- | --- |
| **Filter CVEs…** next to the range | This feed’s CVE ID, first 512 title characters, vendor name or key, and product names. A recognized suggestion selects a scope. | `windows_server`, `Fortinet`, `Linux (vendor)` |
| **Search records** in the header | Opens the full catalog. A phrase is searched in the description. | `remote code execution` |
| **Search** on CVE catalog | The structured query language described below | `title:"remote code execution" AND vendor:microsoft` |

The feed accepts up to 80 characters. Plain text ignores case and treats spaces, underscores and hyphens as equivalent separators. A typed term replaces the previous scope. To combine several conditions, move to the catalog. Use the feed’s ecosystem suggestions when you also want matches from descriptions.

The advanced selectors read the same CVSS version used for that record’s feed severity. **Attack vector** offers Network, Adjacent, Local, Physical and Unknown. **Privileges required** offers None, Low, High and Unknown. Select Unknown to investigate missing or ambiguous vector data. The example `/overview/?period=24h&av=N&pr=N` combines Network and None.

## Windows, Linux and other technology ecosystems

![Windows ecosystem selected on the feed with the scope visible above the timeline](images/windows.png)

Choose **Windows ecosystem** to include both product matches and mentions. Then open the **Windows** card in **Technology ecosystems** and inspect the product and text counts separately.

| Scope | What it includes |
| --- | --- |
| `scope=windows` | Windows product matches and mentions, including terms such as IIS and Exchange Server |
| `scope=winproduct` | Catalog products classified under Windows |
| `scope=wintext` | A Windows term appeared in the title or description without a Windows product match |
| `scope=winserver`, `win10`, `win11`, `winother` | Windows Server, Windows 10, Windows 11 or other Windows product matches |
| `scope=v.microsoft` | The Microsoft vendor across its products |
| `scope=linux` | Linux ecosystem, including kernel and distribution terms such as Ubuntu, Debian and RHEL |
| `scope=v.linux` | The Linux vendor. Choose **Linux (vendor)** in the suggestions. |

For a shift focused on servers, bookmark `/overview/?period=7d&scope=winserver`. If a CVE appears only under **Windows mentions only**, check why Windows appears in the source text before assigning it to the server team. A supported client or an example configuration may appear in a description.

The first six cards cover **Windows**, **Linux**, **Web** (for example PHP, React and web servers), **Services** (including mail, DNS and remote access), **Network & VPN** and **Cloud & containers**. Expand **9 more ecosystems** for **Identity**, **Databases**, **Virtualization**, **Security appliances**, **DevOps**, **Collaboration**, **Backup**, **Mobile** and **AI tooling**.

Within one group a product match takes precedence over a text mention, and a CVE counts once. Across groups, matches overlap. For example, IIS can count in both Windows and Web. Some records match no group. Use the published total for a unique count. Each ecosystem chart scales to its own peak, so compare counts before comparing bar heights.

### Which charts follow my filter?

The selected period and advanced vector filters apply across the feed. The technology cards and **Vendor comparison** preserve the wider comparison even after you select an ecosystem, vendor or term. The timeline, severity, records, **Changes and priorities**, weaknesses and EPSS panels follow the chosen scope. Selecting an individual interval, cell or severity opens the corresponding subset in the records list.

| Chart or panel | How to use it |
| --- | --- |
| **Vendor comparison** | **Key vendors** shows Microsoft, Cisco, Fortinet, Apple, Google, Linux, Apache and Red Hat. **Top 8** ranks the vendors in this period. Toggle **Most CVEs** and **Name A–Z** to change the order. Click a vendor to set the feed scope. |
| **Severity breakdown** | Select a severity to inspect its records. The feed uses the first valid CVSS score in order 3.1, 4.0, 3.0. Critical starts at 9, High at 7 and Medium at 4. Low is above 0 and below 4. None means 0. Unscored means no usable score in those versions. |
| **Trending products** | Compare prior and current counts. The table ranks up to seven current products by absolute increase in CVE count. A large percentage may reflect a very small baseline. |
| **Severity by vendor** | Select a nonzero cell to see the vendor’s CVEs at that severity. A record involving multiple vendors contributes once to each matching vendor row. |
| **CVSS severity vs EPSS probability** | Check the coverage count first. Only records with both scores appear. Larger dots represent more records in a score range. The scale expands below 10%. Open **Data by score range** for the exact intervals. |
| **Top weaknesses** | Select a CWE to see its CVEs. One CVE can carry several distinct CWEs. |
| **Exploitation likelihood** | Inspect EPSS bands below 1%, 1% to below 10%, 10% to below 50%, 50% and above, or missing. A missing EPSS score remains separate from a measured zero. |

**Two KEV counts answer different questions.** The **KEV** tab lists records published in the selected window that are currently in CISA’s Known Exploited Vulnerabilities catalog. **Newly added to CISA KEV** (also reached through **KEV watch** on the feed) uses the listing date across all publication years stored locally. It includes the UTC calendar dates touched by the window. An older CVE listed today can appear only in the second view when reviewing today’s publications.

The records list shows ten entries at a time. Use **CVSS** or **EPSS** for highest score first, or **UTC** for newest publications. In the additions view, use **Added** for newest listings. Every row, in **All**, **KEV** and **High severity**, shows the vendor and product separately from the summary. **+2** beside a product means that two more are affected. On a wide screen, select the row and expand the product name in **Record details** to list them. On a narrower screen, open the record. **Unknown** means that the record names no vendor or product. Nightwatch does not guess one from the description. **Summary unavailable** means that the record has neither a title nor a description.

## CVE catalog and query builder

![Catalog search for the Microsoft vendor, showing the query, shortcuts, export control and results](images/catalog.png)

Open `/cve/?catalog=1`. The catalog lists 20 results per page, most recently updated first. Choose a shortcut such as **Known exploited**, **Critical · CVSS 3.1**, **Microsoft** or **Cisco**, then edit the expression in the search bar.

To build a query visually, open **Query builder**, fill the relevant fields, inspect the preview and choose **Apply Query**. Use **Search** to run an edited expression. **Reset Builder** clears the builder controls. **All CVEs** returns to the full catalog. Signed-in users with an active organization can use **Save** and **Load view** to reuse queries. See [saved views and tags](workspace.md).

### Copyable search recipes

Paste one expression at a time into the catalog search box. Replace project and tag names with your own.

| Goal | Query |
| --- | --- |
| Review recently published Microsoft or Cisco records | `(vendor:microsoft OR vendor:cisco) AND created<=7d` |
| Review known exploited CVEs updated in the last week | `kev:true AND updated<=7d` |
| Check a product within its vendor | `vendor:linux AND product:linux_kernel` |
| Check Microsoft Windows Server 2025 | `vendor:microsoft AND product:windows_server_2025` |
| Find a phrase in either title or description | `title:"remote code execution" OR description:"remote code execution"` |
| Review High CVSS 3.1 records while excluding Critical | `cvss31>=7 AND cvss31<9` |
| Find critical scores on either of two versions | `cvss31>=9 OR cvss40>=9` |
| Combine severity with an EPSS threshold of 10% | `cvss31>=7 AND epss>=0.10` |
| Find a weakness across a fixed calendar month | `cwe:CWE-79 AND created>=2025-01-01 AND created<=2025-01-31` |
| Find records matching subscribed keys in your project | `project:"Web Services" AND kev:true` |
| Revisit personal follow-ups | `userTag:tocheck AND updated<=2w` |

### Field and operator reference

Use the field names exactly as shown. Join conditions with **AND** or **OR**. AND binds first, so use parentheses to keep alternatives together. Each condition counts toward the default five-field limit, including repeated uses of one field. Quote values containing spaces. A standalone word searches the description. A standalone identifier starting with `CVE-` performs an exact ID lookup.

| Field | Operators | Interpretation |
| --- | --- | --- |
| `cve` | `:`, `=` | A partial ID such as `cve:CVE-2025-` or an exact full ID such as `cve=CVE-2099-10001` from the demo |
| `description`, `title` | `:`, `!:`, `=`, `!=` | Contains, excludes substring, exact, unequal. Substring searches ignore case and require three or more characters. |
| `vendor`, `product` | `:` | Vendor key or product name beginning with the given text. Product prefixes can match several releases. Inspect the returned product list. |
| `cwe` | `:` | Searches weakness identifiers. Check the full identifier on a record when similar IDs exist. |
| `cvss20`, `cvss30`, `cvss31`, `cvss40` | `=`, `<`, `<=`, `>`, `>=` | Compare one version with an integer threshold. Use `cvss31>=9` for Critical. Decimal thresholds produce an error. |
| `epss` | Same numeric operators | Values 0 through 1 are fractions. Values above 1 through 100 are percentages. Omit the percent sign. |
| `kev` | `:` | `true` or `false` according to the presence of a KEV listing date |
| `created`, `updated` | Same numeric operators | Publication or latest update. Use a calendar date or a relative cutoff. |
| `project` | `:` | Signed-in user, current organization. Matches any subscribed vendor or product key. A project with no subscriptions gives no matches. |
| `userTag` | `:` | Signed-in user’s existing personal tag, with that exact spelling |

**EPSS example.** Use `epss>=0.01` for at least 1%. The query `epss>=1` sets a threshold of 100%. Both `epss>=10` and `epss>=0.10` mean at least 10%.

**Dates example.** `created>=2025-01-01` starts at the beginning of that date. `created<=7d` starts at the beginning of the date seven days ago. `created>=7d` includes records through the end of that cutoff date and earlier. These two inclusive relative operators compare age. Strict `<` and `>` keep chronological ordering even with relative dates. For an exact day use `updated=2025-01-01`. The relative units are days (`d`), weeks (`w`), 30-day months (`m`) and 365-day years (`y`). A calendar cutoff can give a different result from a rolling feed window.

### Export CSV

1. Run the query and check the returned CVE IDs, result count and filters. Resolve any query warning first. A malformed query can fall back to the full catalog in the export handler.
2. Select **Export CSV** above the results. The export covers the whole match set, up to 10,000 rows. If the limit is exceeded, split the query into nonoverlapping calendar ranges.
3. Open the file as CSV with text columns for external descriptions and identifiers. It contains CVE ID, title, description, vendors and products, weaknesses, UTC creation and update timestamps, KEV, EPSS and four CVSS fields. Check the row count against the catalog and account for updates since the search.

For project reporting, use [Analytics and reports](reports.md). The catalog CSV contains public record fields and omits the private asset review.

## Read a CVE and follow its revisions

![CVE detail with severity, EPSS, CISA KEV, publication dates and section navigation](images/detail.png)

Use **Copy ID** to capture the identifier for a ticket. The date pair shows publication and latest update. For a revised record, start with **History** to see what changed.

| Section | What to check |
| --- | --- |
| **Overview** | Read the description and any impact or action summary. Identify the component, conditions and effect. |
| **Affected products** | Match the vendor, edition, platform, version bounds and status against inventory. Compare **Catalog products** with the **MITRE**, **CPE Configurations**, **Affected Packages** and **OpenCVE Enrichment** tabs where available. |
| **Remediation**, **Advisories**, **References** | Look for a vendor solution or workaround and confirm the applicable release in the advisory. Missing guidance means more evidence is needed. |
| **Metrics** | Compare CVSS 4.0, 3.1, 3.0 and 2, the vector details and available KEV, EPSS and SSVC tabs. The heading shortcuts open the corresponding score tabs. EPSS is a probability estimate for 30 days. KEV indicates recorded exploitation. Neither establishes that a particular asset is affected. |
| **Analysis** | This section links to OpenCVE Cloud. The separately configured local workflow uses **Persian intelligence**. |
| Provider panels | Where available, inspect the underlying JSON using the code icon for MITRE, NVD, Red Hat, Vulnrichment or OpenCVE Enrichment. Check source dates when two accounts differ. |
| **History** | Compare **Values Removed** and **Values Added** by event date. Revisit any triage decision based on an older product list or score. |

After signing in, use **Tags** to attach an existing personal label. **Products & subscriptions** lets authorized users manage project coverage. Under **Tracking**, review project status, assignment and comments for matching accessible projects. See [project workflows](workspace.md) and [asset-level decisions](triage.md). Site superusers with a current organization can follow **Persian intelligence** to [AI Manager](selection-ai.md) for this CVE.

Choose **Show plain JSON** to read the original record. Use **−** and **+** to collapse and expand individual objects. Provider text stays literal, including comparison operators and ampersands.

![Comparing provider JSON and its expandable fields](images/json.png)

### Activity and change details

Open `/activity` as an organization member. Under **Dashboard Settings**, choose **View All CVE Changes** or **View Project Subscription Changes**. Changing the selection saves your preference. Check your subscriptions before relying on the narrower view. If the organization returns no subscription keys for you, the feed can still show all changes.

Activity displays ten changes per page, newest first. Follow a CVE ID for the current page or use the code icon for **View the change details**. The change page at `/cve/<CVE-ID>/changes/<change-ID>` compares the stored record with the preceding snapshot. The first snapshot compares against an empty record.

## Vendors and products

![Vendor and product directory showing counts and the CVE and Subscriptions actions](images/vendors.png)

1. Open `/vendors/` and search for `microsoft`. The two lists search vendor and product names independently. A product can exist under the vendor even if its own name omits the word Microsoft.
2. Click the vendor’s product count to open `/vendors/?vendor=microsoft`. Search within this list for `windows` or `internet_information`. Use **Load more** to fetch another block of up to 20 entries.
3. Choose **CVE** on the product row and inspect the generated catalog query. This gives you the identifiers to reuse in searches. For example, a Windows product may use underscores in the key even when displayed with spaces.
4. Sign in, choose **Subscriptions** on the appropriate row, and select a project where you can manage subscriptions. Subscribe to the vendor for broad coverage or the specific product for focused coverage. Check the project’s **Subscriptions** page afterward.

An exclamation icon warns of frequent CVEs and potentially high notification volume. Check [selection policies](selection-ai.md) and [notification routing](notifications.md) before enabling broad delivery. When reviewing a product such as PHP or React, confirm the vendor on the actual product row. A public ecosystem label alone cannot identify the correct project subscription.

## Weaknesses

![Weakness directory with searchable CWE names and links to matching records](images/weaknesses.png)

Open `/weaknesses/` and enter a full identifier such as `CWE-79` or part of the name. The search ignores case and checks both identifiers and names. The directory shows 20 entries per page. Follow the CWE identifier to the catalog or the external reference to read the definition. Combine the resulting query with a vendor or date to narrow it, for example `cwe:CWE-79 AND vendor:apache`.

The weakness directory depends on a separate import. A CVE may already contain a CWE identifier while the directory still lacks its name. If the directory is empty, check the workflow status in [System health](operations.md).

## Catalog statistics

![Statistics page with annual and cumulative counts and CVSS version tabs](images/statistics.png)

Open `/statistics` from **Catalog statistics** in the feed footer. The yearly chart shows publication volume for each year. The cumulative chart shows the running total. The 24-hour, 7-day, 30-day and 90-day summaries compare recent counts with the preceding periods. Use the **CVSS Scores** tabs to compare rounded scores and severity categories for 2.0, 3.0, 3.1 and 4.0. The remaining panels compare global score distributions, leading vendors and products.

These charts use stored catalog statistics generated by the scheduler. They are independent of your feed filter and project subscriptions. If **Statistics are being prepared** appears, the first complete chart set is still unavailable. Browse the feed while the catalog import completes. If the message persists after import, have an administrator check the **opencve** workflow and its **compute_statistics** task in [operations](operations.md).

## Classify a public product as an administrator

![Classification rules with exact vendor and product inputs, ecosystem selector and preview control](images/rules.png)

An active account with both staff and superuser status can open `/admin/classification/` or **Advanced filters → Preview classification rules**. Changes apply to the shared public feed. Use only public catalog identifiers.

1. Find the exact vendor and product keys in **Vendors**. Confirm that at least one stored CVE contains the pair.
2. Enter the keys and select an **Ecosystem**. For a demonstration, preview `microsoft` and `windows_11` under **Windows** if that pair exists locally. This example already fits a built-in rule, so a preview is enough.
3. Select **Preview matches**. Check the all-years count and up to eight recent examples. The count includes existing built-in matches. It does not predict the increase in the current seven-day chart.
4. For a genuine missing mapping, choose **Enable rule**. Check **Active custom rules** and revisit the feed with a range containing a matching publication. The preview is bound to the same user and ruleset for ten minutes. Preview again after expiry or another administrator’s edits.
5. To undo a custom mapping, preview the exact same vendor, product and ecosystem again, then choose **Remove rule**. Built-in classifications remain in effect.

The system allows 50 custom mappings. Vendor and product keys are limited to 160 characters each. Use exact identifiers instead of wildcard patterns. Custom rules leave private asset assessments and project subscriptions unchanged.

## Troubleshoot unexpected results

| Symptom | Check |
| --- | --- |
| Feed says the catalog may be delayed | The most recent catalog update is over six hours old. Check import health and the scheduler heartbeat. |
| Feed briefly says it is refreshing | Retry after five seconds. If repeated, check the web service and database in [operations](operations.md). |
| Invalid range or filter | Start at `/overview/`. Enter a whole duration within 90 days, avoid duplicate URL fields and use the suggestions for scopes. |
| A recent CVE is missing | Check the UTC cutoff, clear advanced filters and try the full catalog ID. A recent revision may belong to a much older publication. |
| Critical counts differ | Compare the CVSS versions and date fields. The catalog shortcut filters 3.1 only, while the feed can use 4.0 or 3.0 when 3.1 is missing. |
| A project query is empty | Confirm the current organization, project spelling and subscription keys. Check that the local catalog contains a CVE for those keys. |
| The Windows card still includes a removed custom mapping | Inspect built-in product matches and text mentions. An existing match can remain after a custom rule is removed. |

[Handbook](README.md) · [Workspace and subscriptions](workspace.md) · [Operations](operations.md)
