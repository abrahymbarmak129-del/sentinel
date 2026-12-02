# Serves the trained CIC-IDS2017 RandomForest. POST /classify {"features": {name: value,...}} or {"vector":[70 numbers]}
import json, sys, os, joblib, numpy as np, pandas as pd
from http.server import BaseHTTPRequestHandler, HTTPServer
MODEL = joblib.load(os.environ.get('MODEL_PATH', os.path.join(os.path.dirname(__file__), '..', 'model', 'cybersecurity_model.joblib')))
META = json.load(open(os.environ.get('META_PATH', os.path.join(os.path.dirname(__file__), '..', 'model', 'metadata.json'))))
FEATS = META['features']; CLASSES = [str(c) for c in MODEL.classes_]
class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        b = json.dumps(obj).encode(); self.send_response(code); self.send_header('content-type', 'application/json'); self.send_header('content-length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self): self._send(200, {'ok': True, 'features': len(FEATS), 'classes': CLASSES, 'model': META.get('algorithm'), 'test_accuracy': META.get('accuracy')})
    def do_POST(self):
        try:
            d = json.loads(self.rfile.read(int(self.headers.get('content-length', 0))) or b'{}')
            if 'vector' in d: row = dict(zip(FEATS, d['vector']))
            else: row = {k: float(d['features'].get(k, 0)) for k in FEATS}
            X = pd.DataFrame([row], columns=FEATS).replace([np.inf, -np.inf], np.nan)
            p = MODEL.predict_proba(X)[0]; i = int(np.argmax(p))
            top = sorted(zip(CLASSES, p), key=lambda t: -t[1])[:3]
            self._send(200, {'label': CLASSES[i].replace('\ufffd', '-'), 'confidence': round(float(p[i]), 4), 'top3': [[c.replace('\ufffd', '-'), round(float(v), 4)] for c, v in top]})
        except Exception as e: self._send(400, {'error': str(e)[:200]})
    def log_message(self, *a): pass
if __name__ == '__main__': HTTPServer(('127.0.0.1', int(os.environ.get('CLS_PORT', 8601))), H).serve_forever()  # CLS_PORT, never PORT: the host sets PORT for the gateway
