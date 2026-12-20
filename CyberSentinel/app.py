from flask import Flask, render_template, request, jsonify, send_file
from pathlib import Path
from datetime import datetime, timezone
import json, csv, io

app=Flask(__name__)
ROOT=Path(__file__).parent
LOG=ROOT/"logs"/"alerts.jsonl"
LABELS={1:"High",2:"Medium",3:"Low"}

def normalize(x):
    if not isinstance(x,dict): return None
    a=x.get("alert") if isinstance(x.get("alert"),dict) else {}
    try: sev=int(a.get("severity",x.get("severity",3)))
    except (ValueError,TypeError): sev=3
    if sev not in (1,2,3): sev=3
    return {"timestamp":str(x.get("timestamp") or x.get("time") or datetime.now(timezone.utc).isoformat(timespec="seconds")),
      "source":str(x.get("src_addr") or x.get("src_ip") or x.get("source") or "Unknown")[:100],
      "destination":str(x.get("dst_addr") or x.get("dst_ip") or x.get("destination") or "Unknown")[:100],
      "protocol":str(x.get("proto") or x.get("protocol") or "Unknown")[:20],
      "sid":str(a.get("signature_id",x.get("sid","—")))[:40],
      "message":str(a.get("signature") or x.get("message") or x.get("msg") or "Snort alert")[:300],
      "severity":sev,"severity_label":LABELS[sev]}

def read_all():
    out=[]
    if LOG.exists():
        for line in LOG.read_text(encoding="utf-8",errors="replace").splitlines():
            try:
                v=normalize(json.loads(line))
                if v: out.append(v)
            except json.JSONDecodeError: pass
    return out[-1000:]

def write_all(rows):
    LOG.parent.mkdir(exist_ok=True)
    LOG.write_text("".join(json.dumps(x)+"\\n" for x in rows[-1000:]),encoding="utf-8")

@app.get("/")
def home(): return render_template("index.html")

@app.get("/api/alerts")
def alerts():
    rows=read_all()
    return jsonify(alerts=list(reversed(rows)),total=len(rows),
      high=sum(x["severity"]==1 for x in rows),medium=sum(x["severity"]==2 for x in rows),low=sum(x["severity"]==3 for x in rows))

@app.post("/api/demo")
def demo():
    examples=[
      {"src_addr":"192.0.2.10","dst_addr":"192.0.2.20","proto":"TCP","alert":{"signature_id":100001,"signature":"Demo: repeated connection attempts (simulated)","severity":2}},
      {"src_addr":"198.51.100.14","dst_addr":"192.0.2.20","proto":"UDP","alert":{"signature_id":100002,"signature":"Demo: unusual traffic pattern (simulated)","severity":3}},
      {"src_addr":"203.0.113.8","dst_addr":"192.0.2.20","proto":"ICMP","alert":{"signature_id":100003,"signature":"Demo: policy event (simulated)","severity":1}}]
    rows=read_all()+[normalize(x) for x in examples]; write_all(rows)
    return jsonify(ok=True,added=3,note="Synthetic alerts, not real detections.")

@app.post("/api/import")
def import_file():
    f=request.files.get("file")
    if not f: return jsonify(error="Choose a JSON or JSONL file."),400
    raw=f.read(2*1024*1024+1)
    if len(raw)>2*1024*1024: return jsonify(error="File exceeds 2 MB."),413
    try:
        txt=raw.decode("utf-8-sig")
        data=json.loads(txt) if txt.strip().startswith("[") else [json.loads(s) for s in txt.splitlines() if s.strip()]
        if isinstance(data,dict): data=[data]
        if not isinstance(data,list) or not all(isinstance(x,dict) for x in data): raise ValueError("Expected JSON objects.")
    except (UnicodeDecodeError,json.JSONDecodeError,ValueError) as e: return jsonify(error=str(e)),400
    rows=[normalize(x) for x in data]; rows=[x for x in rows if x]
    write_all(read_all()+rows)
    return jsonify(ok=True,imported=len(rows))

@app.get("/api/export")
def export():
    buf=io.StringIO(); cols=["timestamp","severity_label","sid","message","source","destination","protocol"]
    w=csv.DictWriter(buf,fieldnames=cols); w.writeheader()
    for x in read_all(): w.writerow({k:x.get(k,"") for k in cols})
    return send_file(io.BytesIO(buf.getvalue().encode("utf-8-sig")),mimetype="text/csv",as_attachment=True,download_name="cybersentinel_alerts.csv")

@app.post("/api/clear")
def clear(): write_all([]); return jsonify(ok=True)

if __name__=="__main__":
    LOG.parent.mkdir(exist_ok=True)
    app.run(host="127.0.0.1",port=5003,debug=False)
