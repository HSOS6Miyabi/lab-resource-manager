#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Register','Sync')][string]$Mode,
  [string]$ExternalId,[string]$Username,
  [Security.SecureString]$InitialPassword)
$ErrorActionPreference='Stop'
$Root=Join-Path $env:ProgramData 'LabResourceManager'
# The out-of-band administrator installs the non-writable root and bootstrap
# config; the backend may not select a path, executable, user SID or new password.
function Assert-AdminOnly([string]$Path){
  $it=Get-Item -Force -LiteralPath $Path
  if($it.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse points forbidden'}
  $acl=Get-Acl -LiteralPath $Path
  $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  $trusted=@('S-1-5-18','S-1-5-32-544')
  if($owner -notin $trusted){throw 'Unsafe policy owner'}
  foreach($ace in $acl.Access){
    if($ace.AccessControlType -ne 'Allow'){continue}
    $sid=$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    if($sid -notin $trusted){throw 'ACL must restrict this directory and files to SYSTEM and Administrators'}
  }
}
Assert-AdminOnly $Root
$ConfigPath=Join-Path $Root 'host.json'; Assert-AdminOnly $ConfigPath
$c=Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$reg=Join-Path $Root 'identities.json'
if(Test-Path -LiteralPath $reg){Assert-AdminOnly $reg;$local=@(Get-Content -LiteralPath $reg -Raw | ConvertFrom-Json | Where-Object {$_})}else{$local=@()}
function Save-Registry($items){
  $tmp=Join-Path $Root ([guid]::NewGuid().ToString()+'.tmp')
  [IO.File]::WriteAllText($tmp,(ConvertTo-Json -InputObject @($items) -Depth 4))
  if(Test-Path -LiteralPath $reg){[IO.File]::Replace($tmp,$reg,$null)}else{[IO.File]::Move($tmp,$reg)}
}
$rdp=[Security.Principal.SecurityIdentifier]'S-1-5-32-555'
$admins=[Security.Principal.SecurityIdentifier]'S-1-5-32-544'
if($Mode -eq 'Register'){
  if($ExternalId -notmatch '^[A-Za-z0-9_.:-]{1,128}$' -or $Username -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,19}$' -or !$InitialPassword){throw 'Valid application ID, Windows-safe name and SecureString required'}
  if($local | Where-Object {$_.id -eq $ExternalId -or $_.username -eq $Username}){throw 'Identity already managed'}
  if(Get-LocalUser -Name $Username -ErrorAction SilentlyContinue){throw 'Never adopt existing local identities automatically'}
  $u=New-LocalUser -Name $Username -Password $InitialPassword -Description 'LabResourceManager managed standard account'
  $m=[pscustomobject]@{id=$ExternalId;username=$Username;sid=$u.SID.Value}
  try{Save-Registry ($local+@($m))}catch{Disable-LocalUser -SID $u.SID;throw}
  return # No RDP grant on registration.
}
$t=Join-Path $Root 'token';Assert-AdminOnly $t
$uri=[Uri]$c.endpoint
if($uri.Scheme -ne 'https' -or $uri.AbsolutePath -ne '/api/v1/host/grants' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment){throw 'Approved HTTPS grant endpoint required'}
$cache=Join-Path $Root 'lease.json'
function ValidLease($v){
  if(!$v -or [string]$v.resource_id -cne [string]$c.resource_id -or $null -eq $v.users){return $false}
  $until=[DateTimeOffset]::Parse([string]$v.expires_at)
  $left=($until-[DateTimeOffset]::UtcNow).TotalSeconds
  return ($left -gt 0 -and $left -le 300)
}
# Isolated administrative task, not in an application request; await native
# asynchronous TLS network I/O. Disable redirects so the bearer never crosses origins.
$desired=$null
try{
  Add-Type -AssemblyName System.Net.Http
  $handler=[Net.Http.HttpClientHandler]::new();$handler.AllowAutoRedirect=$false
  $client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(8)
  $client.MaxResponseContentBufferSize=4194304
  try{
    $client.DefaultRequestHeaders.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',([IO.File]::ReadAllText($t)).Trim())
    $answer=$client.GetStringAsync($uri).GetAwaiter().GetResult()
    $obj=$answer | ConvertFrom-Json
    if(!(ValidLease $obj)){throw 'Invalid lease'}
    [IO.File]::WriteAllText($cache,$answer);$desired=$obj
  }finally{$client.Dispose();$handler.Dispose()}
}catch{
  if(Test-Path -LiteralPath $cache){Assert-AdminOnly $cache
    try{$old=Get-Content -Raw -LiteralPath $cache | ConvertFrom-Json;if(ValidLease $old){$desired=$old}}catch{}}
}
# Unknown/unprovisioned users stay denied. Empty/expired lease revokes only
# registered managed standard SIDs; no domain/admin/system/different locals touched.
$adminSids=@(Get-LocalGroupMember -SID $admins -ErrorAction Stop | ForEach-Object {$_.SID.Value})
$rdpSids=@(Get-LocalGroupMember -SID $rdp -ErrorAction Stop | ForEach-Object {$_.SID.Value})
foreach($l in $local){
  $id=[Security.Principal.SecurityIdentifier]$l.sid
  $u=Get-LocalUser -SID $id -ErrorAction SilentlyContinue
  if(!$u -or $u.Name -cne $l.username -or $id.Value -in $adminSids){continue}
  $ok=$false
  if($desired){$match=@($desired.users | Where-Object {[string]$_.id -ceq [string]$l.id -and $_.username -ceq $u.Name});$ok=($match.Count -eq 1 -and $u.Enabled)}
  if($ok -and $id.Value -notin $rdpSids){Add-LocalGroupMember -SID $rdp -Member $u}
  if(!$ok -and $id.Value -in $rdpSids){Remove-LocalGroupMember -SID $rdp -Member $u}
}
if(!$desired){throw 'No valid grant lease; registered RDP grants removed'}
