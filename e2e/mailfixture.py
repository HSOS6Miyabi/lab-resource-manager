"""Strictly localhost, memory-only synthetic SMTP capture. This fixture does not relay mail."""
import email, email.policy, queue, re, socketserver, threading, time
class Handler(socketserver.StreamRequestHandler):
 def wr(self,body):self.wfile.write(body+b"\r\n");self.wfile.flush()
 def handle(self):
  self.wr(b'220 localhost synthetic ESMTP');recipients=[]
  while line:=self.rfile.readline(8192):
   cmd=line.split(b' ',1)[0].strip().upper()
   if cmd in (b'EHLO',b'HELO'):self.wr(b'250-localhost'); self.wr(b'250 8BITMIME')
   elif cmd==b'MAIL':recipients=[];self.wr(b'250 ok')
   elif cmd==b'RCPT':
    if b'@example.invalid' not in line.lower():self.wr(b'550 local synthetic recipients only');continue
    self.wr(b'250 ok')
   elif cmd==b'DATA':
    self.wr(b'354 go');chunks=[];total=0
    while data:=self.rfile.readline(16384):
     if data==b'.\r\n':break
     total+=len(data)
     if total>2*1024*1024:self.wr(b'552 too large');return
     chunks.append(data[1:] if data.startswith(b'..') else data)
    self.server.inbox.put(email.message_from_bytes(b''.join(chunks),policy=email.policy.default));self.wr(b'250 stored')
   elif cmd==b'QUIT':self.wr(b'221 bye');return
   elif cmd in (b'NOOP',b'RSET'):self.wr(b'250 ok')
   else:self.wr(b'502 unsupported')
class Sink(socketserver.ThreadingTCPServer):
 daemon_threads=True
 def __init__(self):
  super().__init__(('127.0.0.1',0),Handler);self.inbox=queue.Queue();self.messages=[]
 def __enter__(self):
  self.thread=threading.Thread(target=self.serve_forever,daemon=True);self.thread.start();return self
 def __exit__(self,*args):
  self.shutdown();self.server_close();self.thread.join(2)
 def absent(self,to,subject,window=.8):
  end=time.monotonic()+window
  while time.monotonic()<end:
   try:self.messages.append(self.inbox.get(timeout=.1))
   except queue.Empty:pass
  assert not any(to in str(m.get('To','')) and subject in str(m.get('Subject','')) for m in self.messages), 'unexpected initial password mail before address proof'
 def match(self,to,subject,after=0):
  stop=time.monotonic()+12
  while time.monotonic()<stop:
   for m in self.messages[after:]:
    if to in str(m.get('To','')) and subject in str(m.get('Subject','')):return m
   try:self.messages.append(self.inbox.get(timeout=.2))
   except queue.Empty:pass
  raise AssertionError('synthetic SMTP expected message not received: '+subject)
def body(msg):return msg.get_body(preferencelist=('plain',)).get_content()
def token_link(msg,base):
 m=re.search(r'(https?://[^\s<>"\']+/#[a-z_]+=[a-zA-Z0-9_-]+)',body(msg))
 assert m and m[1].startswith(base+'/#'),'unexpected link in synthetic mail'
 return m[1]
