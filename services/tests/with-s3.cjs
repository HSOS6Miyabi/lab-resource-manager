// Install the pinned, development-only S3rver@3.7.1 in isolated node_modules.
const S3rver = require("s3rver");
const fs=require("fs"), os=require("os"), path=require("path"), {spawn}=require("child_process");
(async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"lab-fixture-s3-"));
 const s=new S3rver({port:0,address:"127.0.0.1",directory:dir,silent:true,allowMismatchedSignatures:false,configureBuckets:[{name:"fixture"}]});
 try{
  const address=await s.run();if(!address.port)throw Error("missing ephemeral port");
  const child=spawn("cargo",["test","--locked","--manifest-path",path.join(__dirname,"..","Cargo.toml"),"--test","s3","--","--ignored","--nocapture"],{stdio:"inherit",env:{...process.env,LAB_E2E_S3_ENDPOINT:"http://127.0.0.1:"+address.port}});
  process.exitCode=await new Promise((res,rej)=>{child.once("error",rej);child.once("exit",c=>res(c??1));});
 }finally{await s.close();fs.rmSync(dir,{recursive:true,force:true});}
})().catch(e=>{console.error(e.message);process.exitCode=1;});
