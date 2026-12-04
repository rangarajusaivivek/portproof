import markdown, weasyprint, sys
md=open('pcap-analysis.md').read()
html=markdown.markdown(md, extensions=['tables','fenced_code','md_in_html'])
css="""
@page { size: Letter; margin: 0.75in 0.7in; @bottom-center { content: "Lucky Turkey PCAP analysis v2.3 — page " counter(page) " of " counter(pages); font-size: 8pt; color:#666; } }
body { font-family: 'DejaVu Sans', sans-serif; font-size: 10pt; line-height: 1.42; color:#1a1a1a; }
h1 { font-size: 17pt; color:#0b2545; margin:0 0 8pt; line-height:1.2 }
h2 { font-size: 13pt; color:#0b2545; border-bottom: 1.5px solid #0b2545; padding-bottom:2pt; margin-top:16pt; page-break-after: avoid; }
h3 { font-size: 11pt; color:#13315c; margin-top:12pt; page-break-after: avoid; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 10pt; font-size: 8.6pt; page-break-inside: auto; }
th { background:#0b2545; color:white; text-align:left; padding:4pt 5pt; }
td { border-bottom: 0.5px solid #c8ccd2; padding:3.5pt 5pt; vertical-align: top; }
tr:nth-child(even) td { background:#f4f6f9; }
tr { page-break-inside: avoid; }
code { white-space: pre-wrap; font-family: 'DejaVu Sans Mono', monospace; font-size: 8.4pt; background:#eef1f5; padding:0 2pt; border-radius:2px; word-break: break-word; }
pre { background:#f4f6f9; border-left: 3px solid #13315c; padding:6pt 8pt; white-space: pre-wrap; word-break: break-all; font-size:7.6pt; line-height:1.35; page-break-inside: auto; }
pre code { background:none; font-size:7.6pt; padding:0 }
.box { border: 1.5px solid #13315c; background:#eef3fa; padding: 4pt 12pt; margin: 8pt 0 12pt; }
.box ol { margin: 4pt 0; padding-left: 16pt }
ul, ol { padding-left: 16pt } li { margin-bottom: 2.5pt }
a { color:#13315c; text-decoration:none }
"""
doc=f"<html><head><meta charset='utf-8'><title>Lucky Turkey PCAP analysis v2.3</title><style>{css}</style></head><body>{html}</body></html>"
weasyprint.HTML(string=doc, base_url='.').write_pdf(sys.argv[1] if len(sys.argv) > 1 else 'pcap-analysis.pdf')
