#!/usr/bin/env python3
"""Synthetic database fixture + measured local HTTP latency, no external call, not production capacity."""
import json,os,sys,time,statistics,concurrent.futures,pathlib,subprocess,urllib.parse,shutil,threading
import core_e2e as t
def sample(root,bt):
 c=t.Client(root); c.call("POST","/setup",dict(bootstrap_token=bt,username="benchadmin",password="BenchPass!2468",real_name="Benchmark",email="bench@example.test"));c.call("POST","/auth/login",dict(username="benchadmin",password="BenchPass!2468"))
 u=urllib.parse.urlsplit(os.environ["DATABASE_URL"]);env={**os.environ,"PGHOST":u.hostname,"PGPORT":str(u.port),"PGUSER":u.username,"PGDATABASE":u.path[1:],"PGPASSWORD":urllib.parse.unquote(u.password)}
 pg=os.environ.get("LAB_TEST_PSQL") or shutil.which("psql") or str(pathlib.Path(__file__).resolve().parents[2]/"e2e"/".runtime"/"apt"/"pgroot"/"usr"/"lib"/"postgresql"/"17"/"bin"/"psql")
 sql="""INSERT INTO users(username,real_name,email,student_number,enrollment_year) SELECT 'member'||i,'合成'|| i, 'member'||i||'@example.test','A'||lpad(i::text,6,'0'),2024 FROM generate_series(1,2000) AS i;
 INSERT INTO resources(name,kind) SELECT 'server'||i,'server' FROM generate_series(1,200) AS i;
 INSERT INTO applications(kind,owner_id,snapshot,status) SELECT 'renewal',u.id,jsonb_build_object('real_name',u.real_name,'student_number',u.student_number,'enrollment_year',u.enrollment_year,'lab_id',2,'expires_on','2030-12-31','email',u.email,'student_level','graduate','reason','bench'), 'approved' FROM users u CROSS JOIN generate_series(1,2) r WHERE u.role='member';
 ANALYZE users;ANALYZE applications;ANALYZE resources;"""
 subprocess.run([pg,"-X","-q","-v","ON_ERROR_STOP=1","-c",sql],env=env,check=True,stdout=subprocess.DEVNULL)
 # No cookie mutation in measured calls. Each thread gets its own opener with immutable credential.
 cookie=next(iter(next(h.cookiejar for h in c.http.handlers if hasattr(h,"cookiejar"))))
 state=threading.local();endpoints=["/admin/users?filter.role=member&filter.enrollment_year=2024&sort=student_number&page_size=25","/admin/applications?filter.status=approved&filter.lab_id=2&sort=id&page_size=25","/admin/resources?filter.kind=server&sort=name&page_size=25"]
 def get(i):
  if not hasattr(state,"c"):state.c=t.Client(root)
  st=time.perf_counter();v=state.c.call("GET",endpoints[i%len(endpoints)],extra={"Cookie":cookie.name+"="+cookie.value});assert len(v["items"])==25 and v["total"] in (200,2000,4000)
  return (time.perf_counter()-st)*1000
 for i in range(6):get(i)
 start=time.perf_counter()
 with concurrent.futures.ThreadPoolExecutor(8) as ex:times=sorted(ex.map(get,range(120)))
 elapsed=time.perf_counter()-start
 print(json.dumps({"fixture":{"users":2000,"applications":4000,"resources":200},"http_requests":120,"workers":8,"median_ms":round(statistics.median(times),2),"p95_ms":round(times[113],2),"p99_ms":round(times[118],2),"error_rate":0.0,"max_ms":round(times[-1],2),"requests_per_second":round(120/elapsed,2),"scope":"debug binary; same-host loopback and PostgreSQL; three filtered paginated admin list endpoints; not a deployment SLO"}))
if __name__=="__main__":
 t.run=sample;t.main()


