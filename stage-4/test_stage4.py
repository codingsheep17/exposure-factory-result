import json, os, shutil, socket, subprocess, sys, tempfile, time, unittest
import requests

def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1",0)); return s.getsockname()[1]

class ServerProc:
    def __init__(self, data_dir):
        self.data_dir=data_dir; self.port=free_port(); self.base=f"http://127.0.0.1:{self.port}"; self.proc=None
    def start(self):
        env=dict(os.environ); env["PORT"]=str(self.port); env["EXPOSURE_DATA_DIR"]=self.data_dir
        app=os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py")
        self.proc=subprocess.Popen([sys.executable,'-u',app], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline=time.time()+10
        while time.time()<deadline:
            if self.proc.poll() is not None:
                out,err=self.proc.communicate(); raise RuntimeError((out,err))
            try:
                r=requests.get(self.base+'/health',timeout=0.5)
                if r.status_code==200: return
            except Exception: time.sleep(0.05)
        raise RuntimeError('no health')
    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate();
            try: self.proc.wait(timeout=5)
            except Exception: self.proc.kill(); self.proc.wait(timeout=5)

class Stage4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.mkdtemp(prefix='exp4_'); cls.srv=ServerProc(os.path.join(cls.tmp,'db')); cls.srv.start()
    @classmethod
    def tearDownClass(cls):
        cls.srv.stop(); shutil.rmtree(cls.tmp, ignore_errors=True)
    def setUp(self):
        self.base=self.srv.base
        fixture={"teams":[{"team_id":"t1","token":"tok-t1"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"tok-feed","scanner_token":"tok-scanner","ops_token":"tok-ops"}
        r=requests.post(self.base+'/_test/reset',json=fixture,timeout=5); self.assertEqual(r.status_code,204)
    def h(self,tok,idem=None):
        h={"Authorization":f"Bearer {tok}"};
        if idem: h["Idempotency-Key"]=idem
        return h
    def post(self,path,tok,idem,body):
        return requests.post(self.base+path,json=body,headers=self.h(tok,idem),timeout=5)
    def test_amend_withdraw_and_late_exploit_since(self):
        self.assertEqual(self.post('/releases','tok-feed','r1',{"package":"libz","version":"1.0.0","day":1}).status_code,201)
        self.assertEqual(self.post('/releases','tok-feed','r2',{"package":"libz","version":"1.3.0","day":2}).status_code,201)
        self.assertEqual(self.post('/deployments/d1/scans','tok-scanner','s1',{"day":2,"packages":[{"package":"libz","version":"1.0.0"}]}).status_code,200)
        self.assertEqual(self.post('/advisories','tok-feed','a1',{"advisory_id":"A1","package":"libz","ranges":[{"introduced":None,"fixed":"1.2.0"}],"severity":80,"likelihood":1,"day":3}).status_code,201)
        # amend
        r=self.post('/advisories/A1/amendments','tok-feed','am1',{"day":4,"ranges":[{"introduced":"1.0.0","fixed":"1.3.0"}],"severity":85})
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()['advisory']['amended_day'],4)
        self.assertEqual(r.json()['advisory']['severity'],85)
        # exploit with since
        r=self.post('/advisories/A1/exploited','tok-feed','ex1',{"day":10,"since":5})
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()['advisory']['exploited_day'],5)
        # withdrawn
        r=self.post('/advisories/A1/withdrawal','tok-feed','w1',{"day":11})
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()['advisory']['withdrawn_day'],11)
        # cannot amend withdrawn
        r=self.post('/advisories/A1/amendments','tok-feed','am2',{"day":12,"severity":10})
        self.assertEqual(r.status_code,409)
        self.assertEqual(r.json()['error']['code'],'withdrawn')

    def test_late_scan_and_known_as_of(self):
        self.assertEqual(self.post('/releases','tok-feed','r1',{"package":"libz","version":"1.0.0","day":1}).status_code,201)
        self.assertEqual(self.post('/releases','tok-feed','r2',{"package":"libz","version":"2.0.0","day":1}).status_code,201)
        self.assertEqual(self.post('/deployments/d1/scans','tok-scanner','s1',{"day":5,"packages":[{"package":"libz","version":"1.0.0"}]}).status_code,200)
        # advance time
        self.assertEqual(self.post('/releases','tok-feed','r3',{"package":"other","version":"1.0.0","day":10}).status_code,201)
        # late scan up to 14 days behind is allowed (day  -4 behind? 10-? needs >= -4 => day>= -4 no; rule: day may be up to 14 lower than highest accepted day => day >= highest-14)
        r=self.post('/deployments/d1/scans','tok-scanner','s-late',{"day":0,"packages":[{"package":"libz","version":"2.0.0"}]})
        self.assertEqual(r.status_code,200)
        # too old
        self.assertEqual(self.post('/releases','tok-feed','r4',{"package":"other2","version":"1.0.0","day":20}).status_code,201)
        r=self.post('/deployments/d1/scans','tok-scanner','s-too-old',{"day":5,"packages":[{"package":"libz","version":"2.0.0"}]})
        self.assertEqual(r.status_code,409)
        self.assertEqual(r.json()['error']['code'],'stale_time')
        # known/as_of
        r=requests.get(self.base+'/summary?as_of=5&known=10', headers=self.h('tok-ops'), timeout=5)
        self.assertEqual(r.status_code,200)
        r=requests.get(self.base+'/summary?known=10', headers=self.h('tok-ops'), timeout=5)
        self.assertEqual(r.status_code,422)

    def test_acceptance(self):
        self.assertEqual(self.post('/releases','tok-feed','r1',{"package":"libz","version":"1.0.0","day":1}).status_code,201)
        self.assertEqual(self.post('/deployments/d1/scans','tok-scanner','s1',{"day":1,"packages":[{"package":"libz","version":"1.0.0"}]}).status_code,200)
        self.assertEqual(self.post('/advisories','tok-feed','a1',{"advisory_id":"A1","package":"libz","ranges":[{"introduced":None,"fixed":"2.0.0"}],"severity":90,"likelihood":1,"day":1}).status_code,201)
        # not exposed -> 409
        r=self.post('/acceptances','tok-t1','acbad',{"deployment_id":"d1","advisory_id":"NOPE","until":10,"day":1})
        self.assertEqual(r.status_code,409)
        r=self.post('/acceptances','tok-t1','ac1',{"deployment_id":"d1","advisory_id":"A1","until":10,"day":1})
        self.assertEqual(r.status_code,201)
        # summary should show not overdue and zero weight (as_of must be <= highest accepted day)
        r=requests.get(self.base+'/summary?as_of=1', headers=self.h('tok-ops'), timeout=5)
        self.assertEqual(r.status_code,200)
        body=r.json()
        self.assertEqual(body['overdue'],0)
        self.assertEqual(body['risk'],0)

if __name__=='__main__':
    unittest.main()
