// Development fixture only. Install S3rver@3.7.1 locally; no connection to real buckets.
const S3rver=require('s3rver'), fs=require('node:fs'), os=require('node:os'),path=require('node:path'),{spawn}=require('node:child_process');
(async()=>{const argv=process.argv.slice(2);if(!argv.length)throw Error('Usage: node with-s3.cjs cmd args...');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'lab6-test-s3-')),s=new S3rver({address:'127.0.0.1',port:0,directory:dir,silent:true,allowMismatchedSignatures:false,configureBuckets:[{name:'fixture'}]});
try{const a=await s.run();const p=spawn(argv[0],argv.slice(1),{stdio:'inherit',env:{...process.env,LAB_TEST_S3_URL:'http://127.0.0.1:'+a.port,LAB_TEST_S3_FIXTURE:dir}});process.exitCode=await new Promise((ok,err)=>{p.once('error',err);p.once('exit',c=>ok(c??1));});}
finally{await s.close();fs.rmSync(dir,{recursive:true,force:true});}})().catch(e=>{console.error(e.message);process.exitCode=1});
