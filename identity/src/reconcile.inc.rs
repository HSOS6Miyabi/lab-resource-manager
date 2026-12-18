// UDS only. Only the mail recovery service gets the separate reset bearer;
// neither a portal bearer nor an anonymous LDAP bind can perform a reset.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailReset { username:String,uid_number:u32,password:String }
impl Drop for MailReset{fn drop(&mut self){self.password.zeroize()}}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile { username:String,uid_number:u32,shell:String,ssh_public_keys:Vec<String>,expected_ssh_public_keys:Option<Vec<String>> }
async fn private_read_path(path:&str)->Result<zeroize::Zeroizing<String>,ProvError>{
 use tokio::io::AsyncReadExt;
 use std::os::unix::fs::OpenOptionsExt;
 // Use O_NOFOLLOW, then inspect the file descriptor actually opened.
 let mut opt=std::fs::OpenOptions::new();opt.read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);
 let f=tokio::fs::OpenOptions::from(opt).open(path).await.map_err(|_|ProvError::Unconfigured)?;
 let meta=f.metadata().await.map_err(|_|ProvError::Unconfigured)?;
 if !meta.is_file()||meta.permissions().mode()&0o077!=0||meta.len()>16384{return Err(ProvError::Unconfigured)}
 let mut b=zeroize::Zeroizing::new(String::new());
 f.take(16385).read_to_string(&mut b).await.map_err(|_|ProvError::Unconfigured)?;
 if b.len()>16384||b.trim_end().is_empty()||b.contains('\0'){return Err(ProvError::Unconfigured)} Ok(b)
}
async fn load_private(var:&str)->Result<zeroize::Zeroizing<String>,ProvError>{
 let path=env::var(var).map_err(|_|ProvError::Unconfigured)?;
 private_read_path(&path).await
}
async fn check_reset(s:&App,h:&HeaderMap)->Result<(),ProvError>{
 let a=if let Ok(x)=env::var("LAB_IDENTITY_RECOVERY_TOKEN"){zeroize::Zeroizing::new(x)}else{load_private("LAB_IDENTITY_RECOVERY_TOKEN_FILE").await?};
 if a.trim_end().len()<32{return Err(ProvError::Unconfigured)}
 let got=h.get("authorization").and_then(|v|v.to_str().ok()).and_then(|v|v.strip_prefix("Bearer ")).unwrap_or("");
 if got.is_empty(){return Err(ProvError::Invalid)}
 let want=Sha256::digest(a.trim_end().as_bytes());
 if bool::from(s.cfg.token_hash.ct_eq(want.as_slice())){return Err(ProvError::Unconfigured)}
 if !bool::from(want.ct_eq(&Sha256::digest(got.as_bytes()))){return Err(ProvError::Invalid)} Ok(())
}
async fn scoped_credentials(role:&str,c:&Config)->Result<(String,zeroize::Zeroizing<String>),ProvError>{
 let actor=env::var(format!("LAB_IDENTITY_{role}_DN")).map_err(|_|ProvError::Unconfigured)?;
 let people=env::var("LAB_IDENTITY_USERS_DN").unwrap_or_else(|_|format!("cn=users,{}",c.base));
 if c.base.is_empty()||actor.trim().is_empty()||actor.eq_ignore_ascii_case(&c.base)||actor.to_lowercase().ends_with(&format!(",{}",people.to_lowercase()))||(!actor.to_lowercase().ends_with(&format!(",{}",c.base.to_lowercase()))){return Err(ProvError::Unconfigured)}
 if c.bind_dn.as_ref().is_some_and(|dn|dn.eq_ignore_ascii_case(&actor))||env::var("LAB_IDENTITY_PROVISION_DN").is_ok_and(|v|v.eq_ignore_ascii_case(&actor)){return Err(ProvError::Unconfigured)}
 let other=if role=="RESET"{"PROFILE"}else{"RESET"};
 if env::var(format!("LAB_IDENTITY_{other}_DN")).is_ok_and(|v|v.eq_ignore_ascii_case(&actor)){return Err(ProvError::Unconfigured)}
 Ok((actor,load_private(&format!("LAB_IDENTITY_{role}_PASSWORD_FILE")).await?))
}
async fn scoped_conn(c:&Config,role:&str)->Result<ldap3::Ldap,ProvError>{
 let (dn,pw)=scoped_credentials(role,c).await?;
 let mut l=connect_directory(c).await.map_err(|e|match e{LError::Unconfigured=>ProvError::Unconfigured,_=>ProvError::Down})?;
 if l.simple_bind(&dn,pw.trim_end()).await.map_err(|_|ProvError::Down)?.rc!=0{return Err(ProvError::Down)} Ok(l)
}
fn pvalues(e:&ldap3::SearchEntry,key:&str)->Vec<String>{e.attrs.iter().find(|(k,_)|k.eq_ignore_ascii_case(key)).map(|(_,v)|v.clone()).unwrap_or_default()}
async fn pinned_entry(l:&mut ldap3::Ldap,c:&Config,user:&str,id:u32,fields:&[&str])->Result<(String,ldap3::SearchEntry),ProvError>{
 if !valid_user(user)||user.eq_ignore_ascii_case("root")||id<1000{return Err(ProvError::Invalid)}
 let suffix=env::var("LAB_IDENTITY_USERS_DN").unwrap_or_else(|_|format!("cn=users,{}",c.base));
 let dn=format!("uid={user},{suffix}");
 let ldap3::SearchResult(mut rows,result)=l.search(&dn,ldap3::Scope::Base,&format!("(&(objectClass=posixAccount)(uid={user})(uidNumber={id}))"),fields.to_vec()).await.map_err(|_|ProvError::Down)?;let r=result.rc;
 if r==32{return Err(ProvError::Conflict)} if r!=0{return Err(ProvError::Down)}
 if rows.len()!=1{return Err(ProvError::Conflict)} Ok((dn,ldap3::SearchEntry::construct(rows.pop().unwrap())))
}
async fn do_reset(c:&Config,p:&MailReset)->Result<Value,ProvError>{
 if p.password.len()<12||p.password.len()>1024||p.password.contains('\0'){return Err(ProvError::Invalid)}
 let mut ldap=scoped_conn(c,"RESET").await?;
 let (dn,_)=pinned_entry(&mut ldap,c,&p.username,p.uid_number,&["uidNumber"]).await?;
 let r=ldap.extended(PasswordModify{user_id:Some(&dn),old_pass:None,new_pass:Some(&p.password)}).await.map_err(|_|ProvError::Partial)?;
 if r.1.rc!=0{return Err(if [19,50,53].contains(&r.1.rc){ProvError::Down}else{ProvError::Partial})}
 let _=pinned_entry(&mut ldap,c,&p.username,p.uid_number,&["uidNumber"]).await?;
 ldap_auth(c,&p.username,&p.password,None).await.map_err(|_|ProvError::Partial)?;let _=ldap.unbind().await;
 Ok(json!({"ok":true,"ldap":"applied","smb":"unverified"}))
}
use std::collections::HashSet;
fn keys(xs:&[String],parse_new:bool)->Result<HashSet<String>,ProvError>{
 if xs.len()>64{return Err(ProvError::Invalid)} let mut out=HashSet::new();
 for k in xs{if k.is_empty()||k.len()>8192||k.trim()!=k||k.chars().any(|c|c.is_control())||!out.insert(k.clone()){return Err(ProvError::Invalid)}
 if parse_new && ssh_key::PublicKey::from_openssh(k).is_err(){return Err(ProvError::Invalid)}}
 Ok(out)
}
async fn do_profile(c:&Config,p:&Profile)->Result<Value,ProvError>{
 use ldap3::{Mod,controls::Assertion};
 let allowed=env::var("LAB_IDENTITY_ALLOWED_SHELLS").unwrap_or_else(|_|"/bin/sh,/bin/bash".into()); if !p.shell.starts_with('/')||!allowed.split(',').any(|x|x==p.shell){return Err(ProvError::Invalid)}
 let desired=keys(&p.ssh_public_keys,true)?;let expected=p.expected_ssh_public_keys.as_deref().map(|v|keys(v,false)).transpose()?;
 let mut l=scoped_conn(c,"PROFILE").await?;
 let attrs=&["uidNumber","entryUUID","objectClass","loginShell","sshPublicKey"];
 let (dn,e)=pinned_entry(&mut l,c,&p.username,p.uid_number,attrs).await?;
 let now:HashSet<_>=pvalues(&e,"sshPublicKey").into_iter().collect();
 let del:HashSet<_>=now.difference(&desired).cloned().collect();let add:HashSet<_>=desired.difference(&now).cloned().collect();
 if del.iter().any(|k| ssh_key::PublicKey::from_openssh(k).is_err()){return Err(ProvError::Conflict)}
 if now!=desired && (expected.as_ref().is_some_and(|x|x!=&now)||(!del.is_empty()&&expected.is_none())){return Err(ProvError::Conflict)}
 let mut mods=vec![];
 if !add.is_empty()&&!pvalues(&e,"objectClass").iter().any(|x|x.eq_ignore_ascii_case("ldapPublicKey")) {mods.push(Mod::Add("objectClass".to_string(),one("ldapPublicKey")))}
 if !del.is_empty(){mods.push(Mod::Delete("sshPublicKey".to_string(),del))}
 if !add.is_empty(){mods.push(Mod::Add("sshPublicKey".to_string(),add))}
 if pvalues(&e,"loginShell")!=vec![p.shell.clone()]{mods.push(Mod::Replace("loginShell".to_string(),one(&p.shell)))}
 if !mods.is_empty(){
  let uuid=pvalues(&e,"entryUUID");if uuid.len()!=1||uuid[0].len()!=36||!uuid[0].bytes().all(|b|b.is_ascii_hexdigit()||b==b'-'){return Err(ProvError::Down)}
  let mut assertion=Assertion::new(format!("(&(entryUUID={})(uidNumber={}))",uuid[0],p.uid_number));assertion.crit=true;
  let r=l.with_controls(assertion).modify(&dn,mods).await.map_err(|_|ProvError::Partial)?;
  if r.rc!=0{return Err(if [16,20,122].contains(&r.rc){ProvError::Conflict}else{ProvError::Down})}
 }
 let (_,after)=pinned_entry(&mut l,c,&p.username,p.uid_number,attrs).await?;
 let observed:HashSet<_>=pvalues(&after,"sshPublicKey").into_iter().collect();
 if observed!=desired||pvalues(&after,"loginShell")!=vec![p.shell.clone()]{return Err(ProvError::Conflict)}
 let _=l.unbind().await;Ok(json!({"ok":true,"ldap":"applied","shell":"applied","ssh_public_keys":"applied","smb":"unverified"}))
}
fn job_result(r:Result<Result<Value,ProvError>,tokio::time::error::Elapsed>)->Response{match r{
 Ok(Ok(v))=>resp(StatusCode::OK,v),Ok(Err(ProvError::Invalid))=>err(StatusCode::UNPROCESSABLE_ENTITY,"invalid_request"),
 Ok(Err(ProvError::Conflict))=>err(StatusCode::CONFLICT,"identity_or_key_set_changed"),Ok(Err(ProvError::Unconfigured))=>err(StatusCode::SERVICE_UNAVAILABLE,"dedicated_writer_not_configured"),
 Ok(Err(ProvError::Down))=>err(StatusCode::SERVICE_UNAVAILABLE,"directory_unavailable_or_schema_unsupported"),_=>err(StatusCode::SERVICE_UNAVAILABLE,"outcome_unknown_reconcile")
}}
async fn reconcile(State(s):State<S>,h:HeaderMap,Json(p):Json<Profile>)->Response{
 if let Some(r)=protected(&s,&h){return r}let _a=match s.busy.try_acquire(){Ok(v)=>v,_=>return err(StatusCode::TOO_MANY_REQUESTS,"busy")};
 job_result(timeout(Duration::from_secs(14),do_profile(&s.cfg,&p)).await)
}
async fn recovery_guard(s:&App,h:&HeaderMap)->Result<(),Response>{
 match check_reset(s,h).await{Ok(())=>Ok(()),Err(ProvError::Invalid)=>Err(err(StatusCode::UNAUTHORIZED,"unauthorized")),_=>Err(err(StatusCode::SERVICE_UNAVAILABLE,"recovery_not_configured"))}
}
async fn recover(State(s):State<S>,h:HeaderMap,Json(p):Json<MailReset>)->Response{
 if let Err(r)=recovery_guard(&s,&h).await{return r}let _a=match s.busy.try_acquire(){Ok(v)=>v,_=>return err(StatusCode::TOO_MANY_REQUESTS,"busy")};
 job_result(timeout(Duration::from_secs(14),do_reset(&s.cfg,&p)).await)
}
async fn capability(State(s):State<S>,h:HeaderMap)->Response{
 if let Err(r)=recovery_guard(&s,&h).await{return r}
 if s.cfg.uri.as_deref().is_none_or(|u|!u.starts_with("ldaps://"))||scoped_credentials("RESET",&s.cfg).await.is_err(){return err(StatusCode::SERVICE_UNAVAILABLE,"recovery_not_configured")}
 resp(StatusCode::OK,json!({"ok":true,"configured":true}))
}
