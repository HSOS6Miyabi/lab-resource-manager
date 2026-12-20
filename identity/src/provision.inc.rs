fn safe_new_home(path:&str,user:&str,roots:&str)->bool{
 fn parts(v:&str)->Option<Vec<&str>> {
   let p:Vec<_>=v.strip_prefix('/')?.split('/').collect();
   if v.len()>512||p.len()>16||p.iter().any(|s|s.is_empty()||s.len()>128||matches!(*s,"."|"..")||!s.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))){return None}
   if ["bin","sbin","boot","dev","etc","lib","lib64","proc","root","run","sys","tmp","usr"].contains(&p[0])||(p[0]=="var"&&p.get(1).is_some_and(|v|["tmp","run","log","lock"].contains(v))){return None}
   Some(p)
 }
 let Some(p)=parts(path) else{return false};
 p.len()>1&&p.last()==Some(&user)&&roots.split(',').any(|r|parts(r).is_some()&&!["/srv","/var","/mnt","/media","/opt"].contains(&r)&&path.strip_prefix(r).is_some_and(|s|s.starts_with('/')))
}
// Restricted UDS-only operation. External usernames cannot supply LDAP filters,
// DNs, privileged groups, OS paths, executable strings or a bind identity.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provision{ id:Value,username:String,uid_number:u32,gid_number:u32,real_name:String,email:String,shell:String,initial_password:String,home_directory:Option<String> }
impl Drop for Provision{fn drop(&mut self){self.initial_password.zeroize()}}
fn one(s:&str)->std::collections::HashSet<String>{std::iter::once(s.to_string()).collect()}
fn attrs(v:Vec<(&str,Vec<String>)>)->Vec<(String,std::collections::HashSet<String>)>{v.into_iter().map(|(k,v)|(k.to_string(),v.into_iter().collect())).collect()}
fn vs(v:&[&str])->Vec<String>{v.iter().map(|s|s.to_string()).collect()}
enum ProvError{Unconfigured,Conflict,Invalid,Down,Partial}
fn valid_provision_ids(uid:u32,gid:u32,minimum_uid:u32,maximum_uid:u32)->bool{
 let allowed=1000..=2_000_000_000;
 // 65534 is the unprivileged overflow identity, not an allocatable private ID.
 allowed.contains(&uid)&&allowed.contains(&gid)&&uid!=65534&&gid!=65534
   &&(minimum_uid..=maximum_uid).contains(&uid)
}
async fn prov_ldap(c:&Config,p:&Provision)->Result<Value,ProvError>{
 use ldap3::{Scope,SearchEntry,Mod};
 let id=match &p.id{Value::String(s) if valid_id(s)=>s.clone(),Value::Number(n) if n.is_u64()=>n.to_string(),_=>return Err(ProvError::Invalid)};
 if !valid_user(&p.username)||p.username=="root"||p.real_name.trim().is_empty()||p.real_name.len()>160||p.email.len()>254||p.email.bytes().any(|v|v<32)||!p.email.contains('@')||p.initial_password.len()<12||p.initial_password.len()>1024||p.initial_password.contains('\0'){return Err(ProvError::Invalid)}
 let home=p.home_directory.clone().unwrap_or_else(||format!("/home/{}",p.username));
 let allowed=env::var("LAB_IDENTITY_ALLOWED_HOME_ROOTS").unwrap_or_else(|_|"/home".into());
 if !safe_new_home(&home,&p.username,&allowed){return Err(ProvError::Invalid)}
 let minimum=env::var("LAB_IDENTITY_PROVISION_UID_MIN").ok().and_then(|x|x.parse::<u32>().ok()).unwrap_or(10000).max(1000);
 let maximum=env::var("LAB_IDENTITY_PROVISION_UID_MAX").ok().and_then(|x|x.parse::<u32>().ok()).unwrap_or(2_000_000_000);
 if !valid_provision_ids(p.uid_number,p.gid_number,minimum,maximum){return Err(ProvError::Invalid)}
 let shells=env::var("LAB_IDENTITY_ALLOWED_SHELLS").unwrap_or_else(|_|"/bin/sh,/bin/bash".into());
 if !p.shell.starts_with('/')||p.shell.contains("..")||!shells.split(',').any(|x|x==p.shell){return Err(ProvError::Invalid)}
 let service=env::var("LAB_IDENTITY_PROVISION_DN").map_err(|_|ProvError::Unconfigured)?;
 let keyfile=env::var("LAB_IDENTITY_PROVISION_PASSWORD_FILE").map_err(|_|ProvError::Unconfigured)?;
 let service_pwd=private_read_path(&keyfile).await?;
 let mut ldap=connect_directory(c).await.map_err(|e|match e{LError::Unconfigured=>ProvError::Unconfigured,_=>ProvError::Down})?;
 if ldap.simple_bind(&service,service_pwd.trim_end()).await.map_err(|_|ProvError::Down)?.rc!=0{return Err(ProvError::Down)}
 let suffix=env::var("LAB_IDENTITY_USERS_DN").unwrap_or_else(|_|format!("cn=users,{}",c.base));
 let groups=env::var("LAB_IDENTITY_GROUPS_DN").unwrap_or_else(|_|format!("cn=groups,{}",c.base));
 let dn=format!("uid={},{}",p.username,suffix);let cn=format!("lab-u-{}",p.gid_number);let gdn=format!("cn={cn},{groups}");
 let marker=format!("LabResourceManager:id={id}");let pending=format!("{marker}:pending");let active=format!("{marker}:active");
 let ufilter=format!("(|(uid={})(uidNumber={}))",p.username,p.uid_number);
 let ures=ldap.search(&c.base,Scope::Subtree,&ufilter,vec!["uid","uidNumber","gidNumber","description","homeDirectory"]).await.map_err(|_|ProvError::Down)?.success().map_err(|_|ProvError::Down)?.0;
 let existing=if ures.len()>1{return Err(ProvError::Conflict)}else{ures.into_iter().next().map(SearchEntry::construct)};
 let gfilter=format!("(&(objectClass=posixGroup)(|(gidNumber={})(cn={cn})))",p.gid_number);
 let gres=ldap.search(&c.base,Scope::Subtree,&gfilter,vec!["cn","gidNumber","description"]).await.map_err(|_|ProvError::Down)?.success().map_err(|_|ProvError::Down)?.0;
 fn eq(e:&SearchEntry,n:&str,x:&str)->bool{e.attrs.iter().find(|(k,_)|k.eq_ignore_ascii_case(n)).is_some_and(|(_,v)|v.len()==1&&v[0]==x)}
 if let Some(ref u)=existing{
   if !u.dn.eq_ignore_ascii_case(&dn)||!eq(u,"uid",&p.username)||!eq(u,"uidNumber",&p.uid_number.to_string())||!eq(u,"gidNumber",&p.gid_number.to_string())||!(eq(u,"description",&active)||eq(u,"description",&pending)){return Err(ProvError::Conflict)}
 }
 if gres.len()>1{return Err(ProvError::Conflict)}
 if let Some(g)=gres.into_iter().next().map(SearchEntry::construct){
   if !g.dn.eq_ignore_ascii_case(&gdn)||!eq(&g,"cn",&cn)||!eq(&g,"gidNumber",&p.gid_number.to_string())||!eq(&g,"description",&marker){return Err(ProvError::Conflict)}
 }else{
   let r=ldap.add(&gdn,attrs(vec![("objectClass",vs(&["top","posixGroup"])),("cn",vs(&[&cn])),("gidNumber",vec![p.gid_number.to_string()]),("description",vs(&[&marker]))])).await.map_err(|_|ProvError::Down)?;
   if r.rc!=0{return Err(if r.rc==68{ProvError::Conflict}else{ProvError::Down})}
 }
 if existing.as_ref().is_some_and(|u|eq(u,"description",&active)){
   let current=existing.as_ref().unwrap().attrs.iter().find(|(k,_)|k.eq_ignore_ascii_case("homeDirectory")).and_then(|(_,v)|if v.len()==1{Some(&v[0])}else{None}).filter(|h|safe_new_home(h,&p.username,&allowed)).ok_or(ProvError::Conflict)?;
   return Ok(json!({"ok":true,"posix":"provisioned","smb":"unverified","idempotent":true,"home_directory":current,"primary_group":{"name":cn,"gid_number":p.gid_number}}))
 }
 if existing.is_none(){
   let r=ldap.add(&dn,attrs(vec![("objectClass",vs(&["top","inetOrgPerson","posixAccount"])),("cn",vs(&[&p.real_name])),("sn",vs(&[&p.real_name])),("displayName",vs(&[&p.real_name])),("mail",vs(&[&p.email])),("uid",vs(&[&p.username])),("uidNumber",vec![p.uid_number.to_string()]),("gidNumber",vec![p.gid_number.to_string()]),("homeDirectory",vec![home.clone()]),("loginShell",vs(&[&p.shell])),("description",vs(&[&pending]))])).await.map_err(|_|ProvError::Partial)?;
   if r.rc!=0{return Err(if r.rc==68{ProvError::Conflict}else{ProvError::Partial})}
 }
 let r=ldap.extended(PasswordModify{user_id:Some(&dn),old_pass:None,new_pass:Some(&p.initial_password)}).await.map_err(|_|ProvError::Partial)?;
 if r.1.rc!=0{return Err(ProvError::Partial)}
 // Verify separate user authentication; do not claim activation solely based on
 // a successful write. Never compare, fetch, derive or inject a Windows hash.
 ldap_auth(c,&p.username,&p.initial_password,None).await.map_err(|_|ProvError::Partial)?;
 let done=ldap.modify(&dn,vec![Mod::Delete("description".to_string(),one(&pending)),Mod::Add("description".to_string(),one(&active))]).await.map_err(|_|ProvError::Partial)?;
 if done.rc!=0{return Err(ProvError::Partial)}
 let so=ldap.search(&dn,Scope::Base,"(objectClass=posixAccount)",vec!["uid","uidNumber","gidNumber","homeDirectory"]).await.map_err(|_|ProvError::Partial)?.success().map_err(|_|ProvError::Partial)?.0;
 let e=so.into_iter().next().map(SearchEntry::construct).ok_or(ProvError::Partial)?;
 if !eq(&e,"uid",&p.username)||!eq(&e,"uidNumber",&p.uid_number.to_string())||!eq(&e,"gidNumber",&p.gid_number.to_string())||!eq(&e,"homeDirectory",&home){return Err(ProvError::Partial)}
 let _=ldap.unbind().await;
 Ok(json!({"ok":true,"posix":"provisioned","smb":"unverified","idempotent":false,"home_directory":home,"primary_group":{"name":cn,"gid_number":p.gid_number}}))
}
async fn provision(State(s):State<S>,h:HeaderMap,Json(p):Json<Provision>)->Response {
 if let Some(r)=protected(&s,&h){return r}
 let _permit=match s.busy.try_acquire(){Ok(p)=>p,Err(_)=>return err(StatusCode::TOO_MANY_REQUESTS,"busy")};
 match timeout(Duration::from_secs(16),prov_ldap(&s.cfg,&p)).await{
  Ok(Ok(v))=>resp(StatusCode::OK,v),
  Ok(Err(ProvError::Invalid))=>err(StatusCode::UNPROCESSABLE_ENTITY,"invalid_provision_request"),
  Ok(Err(ProvError::Conflict))=>err(StatusCode::CONFLICT,"identity_collision"),
  Ok(Err(ProvError::Unconfigured))=>err(StatusCode::SERVICE_UNAVAILABLE,"provisioning_not_configured"),
  Ok(Err(ProvError::Down))=>err(StatusCode::SERVICE_UNAVAILABLE,"directory_unavailable"),
  _=>err(StatusCode::SERVICE_UNAVAILABLE,"provision_incomplete_reconcile"),
 }
}

#[cfg(test)]
mod provision_ids_tests{
 use super::valid_provision_ids;
 #[test]
 fn private_gid_is_independent_of_uid_and_its_site_bounds(){
   assert!(valid_provision_ids(16032,9000,10000,17000));
   assert!(valid_provision_ids(16032,2_000_000_000,10000,17000));
   assert!(valid_provision_ids(16032,16032,10000,17000));
   assert!(!valid_provision_ids(9999,9000,10000,17000));
   assert!(!valid_provision_ids(17001,9000,10000,17000));
   assert!(!valid_provision_ids(16032,9000,17000,10000));
 }
 #[test]
 fn both_ids_stay_inside_the_hard_range_and_exclude_overflow(){
   for id in [0,999,65534,2_000_000_001,u32::MAX]{
     assert!(!valid_provision_ids(id,16032,0,u32::MAX));
     assert!(!valid_provision_ids(16032,id,0,u32::MAX));
   }
   assert!(valid_provision_ids(1000,2_000_000_000,1000,u32::MAX));
   assert!(valid_provision_ids(2_000_000_000,1000,1000,u32::MAX));
 }
}
