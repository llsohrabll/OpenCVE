"""Generate ephemeral reports locally from the same authorized tables as the screen."""
from datetime import datetime, date, timezone
from decimal import Decimal
from io import BytesIO
from pathlib import Path
import re
from threading import Lock

MIME_TYPES = {
    "pdf": "application/pdf",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}


def excel(ctx):
    import xlsxwriter
    buf = BytesIO()
    book = xlsxwriter.Workbook(buf,{"in_memory":True,"strings_to_formulas":False,"strings_to_urls":False})
    book.set_properties({"title":"OpenCVE | Analyst report","author":"OpenCVE"})
    def style(**opts):
        return book.add_format(dict(font_name="Arial",font_size=10,valign="vcenter",**opts))
    title = book.add_format(dict(font_name="Arial",bold=True,font_size=14,font_color="#16395A",
                                 bottom=2,bottom_color="#197F79",valign="vcenter"))
    header = style(bold=True,bg_color="#173B59",font_color="#FFFFFF")
    muted = style(font_color="#44627A")
    plain = style(font_color="#18364C")
    body = style(text_wrap=True,font_color="#18364C")
    dt = style(num_format="yyyy-mm-dd hh:mm:ss")
    day = style(num_format="yyyy-mm-dd")
    money = style(num_format="0.00000000")
    overview = dict(title="Report",headers=["Filter","Value"],rows=ctx["meta"])
    for table in [overview,*ctx["tables"].values()]:
        name, fields,rows = (table[k] for k in ("title","headers","rows"))
        sheet = book.add_worksheet(name)
        sheet.hide_gridlines(2)
        sheet.freeze_panes(5,2)
        sheet.set_landscape()
        sheet.fit_to_pages(1,0)
        sheet.set_margins(.25,.25,.25,.25)
        sheet.set_default_row(15)
        sheet.set_column(0,0,2.5)
        sheet.set_row(1,24)
        sheet.set_row(4,22)
        sheet.merge_range(1,1,1,len(fields),"OpenCVE  /  "+ctx["org"].name,title)
        sheet.write_string(2,1,name,muted)
        sheet.repeat_rows(0,4)
        sheet.set_footer("&L"+ctx["period_label"]+"   "+ctx["tz"]+"&R&P / &N")
        widths = []
        for j,h in enumerate(fields,1):
            width = max([len(h)+5,18]+[len(str(row[j-1]))+3 for row in rows[:300]])
            width = min(width,94 if h=="Value" else 48)
            if j==1:
                width=max(width,len(name)+3)
            widths.append(width)
            sheet.set_column(j,j,width)
            sheet.write_string(4,j,h,header)
        for i,row in enumerate(rows,5):
            height = 15
            for j,value in enumerate(row,1):
                if value is None:
                    sheet.write_blank(i,j,None,plain)
                elif isinstance(value,datetime):
                    zone = timezone.utc if fields[j-1].endswith("UTC") else ctx["zone"]
                    sheet.write_datetime(i,j,value.astimezone(zone).replace(tzinfo=None),dt)
                elif isinstance(value,date):
                    sheet.write_datetime(i,j,value,day)
                elif isinstance(value,bool):
                    sheet.write_boolean(i,j,value,plain)
                elif isinstance(value,(Decimal,float,int)):
                    sheet.write_number(i,j,float(value),money if isinstance(value,Decimal) else plain)
                else:
                    value = str(value)
                    wrap = len(value)+1 > widths[j-1]
                    if wrap:
                        height = max(height,min(120,16*(2+len(value)//widths[j-1])))
                    sheet.write_string(i,j,value,body if wrap else plain)
            if height>15:
                sheet.set_row(i,height)
        sheet.autofilter(4,1,max(5,4+len(rows)),len(fields))
    book.close()
    return buf.getvalue()


_pdf_lock = Lock()


def pdf(ctx):
    # ReportLab's dynamic font registry is shared between requests in one worker.
    with _pdf_lock:
        return _render(ctx)


def _render(ctx):
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from arabic_reshaper import reshape
    from bidi.algorithm import get_display
    for name in ("Regular","Bold"):
        key = "Vazir-"+name
        if key not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(key,str(Path(__file__).parent/"fonts"/(key+".ttf"))))
    out = BytesIO()
    w,h = A4
    page = Canvas(out,pagesize=A4,pageCompression=1)
    page.setTitle("OpenCVE | Management report")
    page.setAuthor("OpenCVE")
    navy, ink, muted, green = "#102E46","#183C51","#456375","#006E64"

    def paint(x,y,text,size=10,color=ink,bold=False,right=False,limit=520):
        name = "Vazir-Bold" if bold else "Vazir-Regular"
        s = re.sub(r"[\x00-\x1f\u202a-\u202e\u2066-\u2069]"," ",str(text))[:600]
        def shaped(t):
            return get_display(reshape(t),base_dir="R" if right else "L")
        drawn = shaped(s)
        if pdfmetrics.stringWidth(drawn,name,size)>limit:
            lo,hi = 0,len(s)
            while hi-lo>1:
                mid=(lo+hi)//2
                if pdfmetrics.stringWidth(shaped(s[:mid]+"…"),name,size)<limit:
                    lo=mid
                else:
                    hi=mid
            drawn=shaped(s[:lo]+"…")
        page.setFont(name,size)
        page.setFillColor(color)
        (page.drawRightString if right else page.drawString)(x,h-y,drawn)

    def rect(x,y,width,height,color):
        page.setFillColor(color)
        page.rect(x,h-y-height,width,height,stroke=0,fill=1)

    rect(0,0,w,85,navy)
    rect(0,85,w,4,"#15A89C")
    paint(35,34,"OpenCVE   /   "+ctx["org"].name,12,"#FFFFFF",True,limit=235)
    paint(560,36,"گزارش مدیریتی آسیب‌پذیری‌ها",17,"#FFFFFF",True,True,275)
    paint(35,64,ctx["period_label"]+"     "+ctx["tz"],10,"#D8E9F0")
    paint(35,110,"Projects   "+ctx["projects_label"],10,ink,True,limit=360)
    paint(560,110,ctx["mode"]+"  /  "+ctx["period"],10,muted,right=True,limit=150)
    paint(35,129,"Comparison   "+ctx["prior_label"],9,muted)
    rect(35,148,525,86,"#EEF5F5")
    for n,(title,value) in enumerate([("یافتهٔ باز تأییدشده",ctx["exposure"]["confirmed"]),
            ("بهره‌برداری جدید",ctx["counts"]["kev"]),("بحرانی",ctx["counts"]["critical"]),
            ("آسیب‌پذیری یکتا",ctx["counts"]["distinct"])]):
        paint(146+n*131,180,value,19,green,True,True)
        paint(146+n*131,208,title,10,ink,False,True,120)
    lines = ctx["summary"].split(". ")
    for i,line in enumerate(lines[:4]):
        paint(560,258+18*i,line.rstrip(".")+".",10,ink,False,True)
    paint(560,351,"اولویت‌های پیگیری و تصمیم بعدی",14,navy,True,True)
    paint(35,351,"01   /   PRIORITIES",9,green,True)
    if not ctx["top"]:
        paint(560,403,"در داده‌های موجود، تغییری مطابق فیلترهای انتخابی ثبت نشده است.",12,muted,False,True)
    for i,(cid,risk,scope,change,status,owner,due,action) in enumerate(ctx["top"]):
        y = 365+i*68
        rect(35,y,525,.7,"#CEDCDE")
        paint(35,y+19,cid+"    "+risk,11,"#A72D31" if risk=="Critical" else navy,True,limit=260)
        paint(560,y+19,action,10,green,True,True,245)
        paint(35,y+38,scope+"   /   "+change,9,ink)
        paint(35,y+55,status.replace("_"," ")+"     "+(owner or "No confirmed owner")+"     Due  "+str(due or "—"),9,muted)
    rect(35,710,525,1,navy)
    d = ctx["delivery"]
    paint(35,732,f'Provider items     {d["items"]} recorded     {d["accepted"]} accepted     {d["uncertain"]} uncertain     {d["late"]} overdue',10,navy,True)
    paint(35,752,f'Local history gaps     {ctx["missing"]} current   /   {ctx["earlier_missing"]} prior     •     Last import   '+(
        ctx["sync"].astimezone(ctx["zone"]).strftime("%Y-%m-%d %H:%M") if ctx["sync"] else "Unknown"),9,muted)
    paint(560,775,"آمار بر پایهٔ اشتراک‌های فعلی است. نبود سابقه به معنای نبود خطر نیست.",10,ink,False,True)
    paint(35,807,"OpenCVE   /   "+ctx["stamp"].astimezone(ctx["zone"]).strftime("%Y-%m-%d %H:%M %Z"),9,green)
    paint(560,807,"داخلی   /   ۱",9,green,True,True)
    page.showPage()
    page.save()
    return out.getvalue()
