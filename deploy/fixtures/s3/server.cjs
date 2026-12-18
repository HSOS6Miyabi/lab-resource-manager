// Test-only S3-compatible store. The compose overlay never publishes this port to the host.
'use strict';
const S3rver = require('s3rver');
const fixture = new S3rver({address:'0.0.0.0',port:9000,directory:'/tmp/s3-fixture',silent:true,allowMismatchedSignatures:false,configureBuckets:[{name:'fixture'}]});
fixture.run().then(()=>console.log('Disposable S3 fixture ready')).catch(e=>{console.error(e.message);process.exit(1)});
for(const sig of ['SIGINT','SIGTERM']) process.once(sig,()=>fixture.close().finally(()=>process.exit(0)));
