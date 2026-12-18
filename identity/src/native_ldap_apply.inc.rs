// Native async LDAP transaction executor for the sealed LDIF plan. No
// credential bytes are passed to child processes, disk scratch, or logging.
#[derive(Clone)]
struct LdapStageEntry {
    dn: String,
    attrs: std::collections::BTreeMap<String,Vec<Vec<u8>>>,
}
impl Drop for LdapStageEntry{
    fn drop(&mut self){for vv in self.attrs.values_mut(){for v in vv{v.zeroize()}}}
}
fn ldap_filt(attr:&str,val:&[u8])->String{
    use std::fmt::Write as _;
    let mut s=format!("({attr}=");
    for b in val{let _=write!(s,"\\{b:02x}");}
    s.push(')');s
}
async fn native_import(c:&Config,rows:&[LdapStageEntry])->Result<usize,&'static str>{
    use ldap3::{Scope, controls::RawControl, exop::StartTxn};
    if rows.is_empty(){return Ok(0)}
    let bind=c.bind_dn.as_ref().ok_or("missing_apply_configuration")?;
    let pwpath=c.pwfile.as_ref().ok_or("missing_apply_configuration")?;
    if c.ca.is_none(){return Err("ca_file_required")}
    let pass=private_read_path(pwpath).await.map_err(|_|"invalid_bind_secret")?;
    let mut l=connect_directory(c).await.map_err(|_|"ldaps_verification_required")?;
    if l.simple_bind(bind,pass.trim_end()).await.map_err(|_|"ldap_write_not_confirmed")?.rc!=0{
        return Err("ldap_write_not_confirmed");
    }
    for group in rows.chunks(24){
        let mut filter=String::from("(|");
        for e in group{
            filter.push_str(&ldap_filt("entryDN",e.dn.as_bytes()));
            let has=|cl:&str|e.attrs.get("objectclass").is_some_and(|a|a.iter().any(|p|p.eq_ignore_ascii_case(cl.as_bytes())));
            for key in ["uid","uidnumber","gidnumber","sambasid"]{
                let Some(val)=e.attrs.get(key).and_then(|v|v.first())else{continue};
                if key=="gidnumber"{
                    if has("posixgroup"){filter.push_str("(&(objectClass=posixGroup)");filter.push_str(&ldap_filt(key,val));filter.push(')');}
                }else if key=="sambasid"||has("posixaccount"){
                    filter.push_str(&ldap_filt(key,val));
                }
            }
        }
        filter.push(')');
        let (matching,code)=l.search(&c.base,Scope::Subtree,&filter,vec!["1.1"]).await.map_err(|_|"target_conflict_check_unverified")?.success().map(|(r,s)|(r,s.rc)).map_err(|_|"target_conflict_check_unverified")?;
        if code!=0{return Err("target_conflict_check_unverified")}
        if !matching.is_empty(){return Err("destination_changed_or_conflict")}
    }
    let started=l.extended(StartTxn).await.map_err(|_|"ldap_transaction_not_confirmed_recheck_target")?;
    #[cfg(test)] eprintln!("synthetic transaction start rc {} id_length {:?}",started.1.rc,started.0.val.as_ref().map(|x|x.len()));
    if started.1.rc!=0{return Err("ldap_transaction_required")}
    let txn=started.0.val.filter(|v|v.len()<=512).ok_or("ldap_transaction_required")?;
    for row in rows{
        let control=RawControl{ctype:"1.3.6.1.1.21.2".to_owned(),crit:true,val:Some(txn.clone())};
        let attributes=row.attrs.iter().map(|(k,vs)|(k.as_bytes().to_vec(),vs.iter().cloned().collect::<std::collections::HashSet<Vec<u8>>>())).collect();
        match l.with_controls(control).add(&row.dn,attributes).await{
            Ok(r) if r.rc==0=>{},
            _=>{
                let _=l.extended(ldap_end_txn(&txn,false)).await;
                return Err("ldap_transaction_not_confirmed_recheck_target");
            }
        }
    }
    let r=l.extended(ldap_end_txn(&txn,true)).await.map_err(|_|"transaction_outcome_unknown_recheck_target")?;
    if r.1.rc!=0{return Err("ldap_transaction_not_confirmed_recheck_target")}
    for e in rows{
        let keys:Vec<_>=e.attrs.keys().map(String::as_str).collect();
        let (answers,_)=l.search(&e.dn,Scope::Base,"(objectClass=*)",keys).await.map_err(|_|"committed_readback_unverified")?.success().map_err(|_|"committed_readback_unverified")?;
        if answers.len()!=1{return Err("committed_readback_unverified")}
        let received=ldap3::SearchEntry::construct(answers.into_iter().next().unwrap());
        for (k,vs) in &e.attrs{
            let mut b=received.attrs.iter().filter(|(a,_)|a.eq_ignore_ascii_case(k)).flat_map(|(_,vs)|vs.iter().map(|v|v.as_bytes().to_vec())).collect::<Vec<_>>();
            b.extend(received.bin_attrs.iter().filter(|(a,_)|a.eq_ignore_ascii_case(k)).flat_map(|(_,vs)|vs.iter().cloned()));
            if k=="objectclass"{
                if !vs.iter().all(|v|b.iter().any(|q|v.eq_ignore_ascii_case(q))){return Err("committed_readback_unverified")}
            }else{
                let mut planned=vs.clone();planned.sort_unstable();b.sort_unstable();
                if planned!=b{return Err("committed_readback_unverified")}
            }
        }
    }
    let _=l.unbind().await;
    Ok(rows.len())
}
fn ldap_end_txn(id:&[u8],commit:bool)->ldap3::exop::Exop{
    fn push(tag:u8,body:&[u8],vec:&mut Vec<u8>){
        vec.push(tag);
        if body.len()<128{vec.push(body.len() as u8);}
        else if body.len()<256{vec.extend([0x81,body.len() as u8]);}
        else{vec.push(0x82);vec.extend((body.len() as u16).to_be_bytes());}
        vec.extend_from_slice(body);
    }
    let mut inner=vec![];
    if !commit{push(1,&[0],&mut inner)}
    push(4,id,&mut inner);
    let mut ber=vec![];
    push(0x30,&inner,&mut ber);
    ldap3::exop::Exop{name:Some("1.3.6.1.1.21.3".to_owned()),val:Some(ber)}
}
