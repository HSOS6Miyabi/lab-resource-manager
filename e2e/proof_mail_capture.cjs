"use strict";
// Only the disposable smoke namespace can reach these loopback sockets.
// No outbound delivery, credentials, or logs containing mail.
const { createServer: tcp } = require("node:net");
const { createServer: http } = require("node:http");
const messages = [];
let smtpReady = false, apiReady = false;
const ready = () => { if (smtpReady && apiReady) console.log("synthetic_mail_ready"); };
tcp(socket => {
  let pending = "", data = "", inBody = false;
  socket.setEncoding("utf8");
  socket.setTimeout(8000, () => socket.destroy());
  socket.on("error", () => {});
  socket.write("220 synthetic fixture ESMTP\r\n");
  socket.on("data", chunk => {
    pending += chunk;
    if (pending.length + data.length > 262144) return socket.destroy();
    while (pending.includes("\n")) {
      const offset = pending.indexOf("\n");
      const line = pending.slice(0,offset).replace(/\r$/, "");
      pending = pending.slice(offset+1);
      if (inBody) {
        if (line !== ".") { data += line.replace(/^\.\./,".")+"\r\n"; continue; }
        if (messages.length>=8) return socket.destroy();
        messages.push(data);
        inBody = false;
        data = "";
        socket.write("250 queued locally\r\n");
      } else if (/^(EHLO|HELO|MAIL FROM:|RCPT TO:|RSET|NOOP)/i.test(line)) {
        socket.write("250 fixture only\r\n");
      } else if (line.toUpperCase()==="DATA") {
        inBody = true;
        socket.write("354 end with period\r\n");
      } else if (line.toUpperCase()==="QUIT") {
        socket.end("221 done\r\n");
      } else {
        socket.write("502 unavailable in fixture\r\n");
      }
    }
  });
}).listen(32187,"127.0.0.1",()=>{ smtpReady=true; ready(); });
http((req,res)=>{
  if (req.url!=="/next" || req.method!=="GET") return res.writeHead(404).end();
  const event=messages.shift();
  if (event===undefined) return res.writeHead(404).end();
  res.writeHead(200,{"Content-Type":"text/plain", "Cache-Control":"no-store"});
  res.end(event);
}).listen(32188,"127.0.0.1",()=>{ apiReady=true; ready(); });
