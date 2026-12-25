// WebAuthn ES256, discoverable platform credentials. No external dependencies.
const pkDecode=s=>{if(typeof s!=='string'||!/^[A-Za-z0-9_-]+$/.test(s)||s.length>16000)throw Error('encoding');return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0))};
const pkHash=async b=>new Uint8Array(await crypto.subtle.digest('SHA-256',b));
const pkText=s=>new TextEncoder().encode(s);
async function pkSchema(env){
 await ensureDiscordAdmins(env);await ensureInstructorDiscord(env);
 await env.DB.batch([
 'CREATE TABLE IF NOT EXISTS passkeys (credential TEXT PRIMARY KEY, kind TEXT NOT NULL, account_id INTEGER NOT NULL, discord_id TEXT NOT NULL, public_key TEXT NOT NULL, counter INTEGER NOT NULL DEFAULT 0)',
 'CREATE TABLE IF NOT EXISTS passkey_challenges (challenge TEXT PRIMARY KEY, kind TEXT NOT NULL, purpose TEXT NOT NULL, session_hash TEXT NOT NULL, expires INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS passkey_enrollment (session_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, expires INTEGER NOT NULL)',
 "CREATE TRIGGER IF NOT EXISTS pk_admin_revoke AFTER UPDATE OF active,discord_user_id ON admin_accounts WHEN NEW.active=0 OR OLD.discord_user_id IS NOT NEW.discord_user_id BEGIN DELETE FROM passkeys WHERE kind='admin' AND account_id=OLD.id; DELETE FROM passkey_enrollment WHERE kind='admin' AND session_hash IN (SELECT token_hash FROM admin_login_sessions WHERE account_id=OLD.id); DELETE FROM admin_login_sessions WHERE account_id=OLD.id; END",
 "CREATE TRIGGER IF NOT EXISTS pk_instructor_revoke AFTER UPDATE OF discord_user_id ON instructors WHEN OLD.discord_user_id IS NOT NEW.discord_user_id BEGIN DELETE FROM passkeys WHERE kind='instructor' AND account_id=OLD.id; DELETE FROM passkey_enrollment WHERE kind='instructor' AND session_hash IN (SELECT token_hash FROM instructor_sessions WHERE instructor_id=OLD.id); DELETE FROM instructor_sessions WHERE instructor_id=OLD.id; END",
 "CREATE TRIGGER IF NOT EXISTS pk_instructor_delete AFTER DELETE ON instructors BEGIN DELETE FROM passkeys WHERE kind='instructor' AND account_id=OLD.id; DELETE FROM instructor_sessions WHERE instructor_id=OLD.id; END"
 ].map(s=>env.DB.prepare(s)));
}
async function revokeInstructorIdentity(env,discordId){
 if(!discordId)return;await pkSchema(env);
 await env.DB.batch([
 env.DB.prepare("DELETE FROM passkeys WHERE discord_id=? AND NOT (kind='admin' AND account_id IN (SELECT id FROM admin_accounts WHERE role='owner'))").bind(discordId),
 env.DB.prepare("UPDATE instructors SET discord_user_id=NULL WHERE discord_user_id=?").bind(discordId),
 env.DB.prepare("UPDATE admin_accounts SET active=0 WHERE discord_user_id=? AND role<>'owner'").bind(discordId)
 ]);
}
async function pkTicket(env,kind,token){await pkSchema(env);await env.DB.prepare('DELETE FROM passkey_enrollment WHERE expires<?').bind(Date.now()).run();await env.DB.prepare('INSERT INTO passkey_enrollment VALUES(?,?,?)').bind(await adminDigest(token),kind,Date.now()+600000).run()}
async function pkAccount(env,kind,id){return env.DB.prepare(kind==='admin'?"SELECT id,discord_user_id FROM admin_accounts WHERE id=? AND active=1 AND discord_user_id IS NOT NULL AND (role='owner' OR (SELECT COUNT(*) FROM instructors i WHERE i.discord_user_id=admin_accounts.discord_user_id)=1)":'SELECT id,discord_user_id FROM instructors WHERE id=? AND discord_user_id IS NOT NULL  AND length(trim(discord_user_id))>0 AND (SELECT COUNT(*) FROM instructors x WHERE x.discord_user_id=instructors.discord_user_id)=1').bind(id).first()}
function pkDer(b){if(b[0]!==48||b[1]!==b.length-2)throw Error('signature');let p=2;const out=new Uint8Array(64);for(let i=0;i<2;i++){if(b[p++]!==2)throw Error('signature');let n=b[p++];if(!n||n>33||p+n>b.length)throw Error('signature');let v=b.slice(p,p+n);p+=n;if(v[0]&128)throw Error('signature');if(v.length===33){if(v[0]!==0)throw Error('signature');v=v.slice(1)}out.set(v,i*32+32-v.length)}if(p!==b.length)throw Error('signature');return out}
async function pkAPI(request,env,kind,action){
 const u=new URL(request.url);if(u.protocol!=='https:'||request.headers.get('origin')!==u.origin)return json({error:'origin'},403);
 try{await pkSchema(env);const b=await request.json();const register=action.startsWith('register');const purpose=register?'register':'login';let account=null,sessionHash='';
 if(register){const s=kind==='admin'?await individualAdminSession(request,env):await instructorSession(request,env);if(!s)throw Error('Discordログインが必要です');account=await pkAccount(env,kind,s.id);const m=(request.headers.get('cookie')||'').match(kind==='admin'?/(?:^|;\s*)lomita_admin_v2=([a-f0-9]{64})/:/(?:^|;\s*)lomita_instructor=([a-f0-9]{64})/);sessionHash=await adminDigest(m[1]);if(!account||!await env.DB.prepare('SELECT 1 FROM passkey_enrollment WHERE session_hash=? AND kind=? AND expires>?').bind(sessionHash,kind,Date.now()).first())throw Error('Discordで再ログインしてください');}
 if(action.endsWith('options')){const challenge=b64url(crypto.getRandomValues(new Uint8Array(32)));await env.DB.batch([env.DB.prepare('DELETE FROM passkey_challenges WHERE expires<?').bind(Date.now()),env.DB.prepare('INSERT INTO passkey_challenges VALUES(?,?,?,?,?)').bind(challenge,kind,purpose,sessionHash,Date.now()+300000)]);return json(register?{challenge,rp:{id:u.hostname,name:'LOMITA POLICE'},user:{id:b64url(pkText(kind+':'+account.id)),name:kind+':'+account.discord_user_id,displayName:kind==='admin'?'LOMITA 管理者':'LOMITA 教官'},pubKeyCredParams:[{type:'public-key',alg:-7}],authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'required',userVerification:'required'},attestation:'none',timeout:60000}:{challenge,rpId:u.hostname,userVerification:'required',timeout:60000});}
 const client=pkDecode(b.clientDataJSON),c=JSON.parse(new TextDecoder().decode(client));if(c.type!==(register?'webauthn.create':'webauthn.get')||c.origin!==u.origin||c.crossOrigin===true)throw Error('client data');
 const consumed=await env.DB.prepare('DELETE FROM passkey_challenges WHERE challenge=? AND kind=? AND purpose=? AND session_hash=? AND expires>?').bind(c.challenge,kind,purpose,sessionHash,Date.now()).run();if(consumed.meta.changes!==1)throw Error('認証期限切れ');
 const a=pkDecode(b.authenticatorData),id=pkDecode(b.id);if(a.length<37||b64url(a.slice(0,32))!==b64url(await pkHash(pkText(u.hostname)))||(a[32]&5)!==5)throw Error('本人確認に失敗しました');const counter=new DataView(a.buffer,a.byteOffset,a.byteLength).getUint32(33);
 if(register){if(!(a[32]&64)||a.length<55||b.algorithm!==-7)throw Error('credential');const n=new DataView(a.buffer,a.byteOffset,a.byteLength).getUint16(53);if(!n||55+n>=a.length||b64url(a.slice(55,55+n))!==b64url(id))throw Error('credential ID');await crypto.subtle.importKey('spki',pkDecode(b.publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const sessionTable=kind==='admin'?'admin_login_sessions':'instructor_sessions';const result=await env.DB.prepare(`INSERT INTO passkeys SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM passkey_enrollment e JOIN ${sessionTable} s ON s.token_hash=e.session_hash WHERE e.session_hash=? AND e.kind=? AND e.expires>? AND s.expires_at>?)`).bind(b64url(id),kind,account.id,account.discord_user_id,b.publicKey,counter,sessionHash,kind,Date.now(),Date.now()).run();if(result.meta.changes!==1)throw Error('登録期限切れ');return json({ok:true});}
 const row=await env.DB.prepare('SELECT * FROM passkeys WHERE credential=? AND kind=?').bind(b64url(id),kind).first();if(!row)throw Error('パスキーが登録されていません');account=await pkAccount(env,kind,row.account_id);if(!account||account.discord_user_id!==row.discord_id)throw Error('利用停止中');if((counter||row.counter)&&counter<=row.counter)throw Error('counter');const key=await crypto.subtle.importKey('spki',pkDecode(row.public_key),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const signed=new Uint8Array(a.length+32);signed.set(a);signed.set(await pkHash(client),a.length);if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,pkDer(pkDecode(b.signature)),signed))throw Error('署名不一致');const token=adminRandomHex();const table=kind==='admin'?'admin_login_sessions':'instructor_sessions',column=kind==='admin'?'account_id':'instructor_id';const results=await env.DB.batch([env.DB.prepare('UPDATE passkeys SET counter=? WHERE credential=? AND counter=?').bind(counter,row.credential,row.counter),env.DB.prepare(`INSERT INTO ${table}(token_hash,${column},expires_at) SELECT ?,account_id,? FROM passkeys WHERE credential=? AND changes()=1`).bind(await adminDigest(token),Date.now()+DISCORD_SESSION_MS,row.credential)]);if(results[1].meta.changes!==1)throw Error('認証をやり直してください');return new Response(JSON.stringify({ok:true}),{headers:{'content-type':'application/json','cache-control':'no-store','set-cookie':kind==='admin'?adminCookie(token,DISCORD_SESSION_SECONDS):instructorCookie(token,DISCORD_SESSION_SECONDS)}});
 }catch(e){return json({error:String(e.message||'認証失敗')},400)}
}
function pkPage(kind){const home='/admin';return new Response(`<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>パスキー認証</title><style>body{font:16px system-ui;padding:24px;max-width:480px;margin:auto}button,a{display:block;margin:16px 0;padding:12px}button{width:100%}</style><h2>LOMITA POLICE パスキー</h2><p>初回はDiscord認証後に登録してください。Face IDなど端末の本人確認を使用します。</p><button onclick="run(false)">パスキーでログイン</button><button onclick="run(true)">パスキーを登録</button><a href="${kind==='admin'?'/admin':'/instructor'}/discord/login">Discordでログイン・再登録</a><a href="${home}">戻る</a><a href="/passkey/${kind==='admin'?'instructor':'admin'}">別の登録済みパスキーを使用</a><p id="msg" role="status"></p><script>
const base='/api/passkey/${kind}/',home='${home}';const dec=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));const enc=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');async function post(p,b){const r=await fetch(base+p,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)});const d=await r.json();if(!r.ok)throw Error(d.error);return d}async function run(reg){const msg=document.getElementById('msg');try{if(!window.PublicKeyCredential)throw Error('このブラウザはパスキー非対応です');const p=reg?'register':'login',o=await post(p+'-options',{});o.challenge=dec(o.challenge);if(reg)o.user.id=dec(o.user.id);const c=await navigator.credentials[reg?'create':'get']({publicKey:o}),r=c.response;const b={id:enc(c.rawId),clientDataJSON:enc(r.clientDataJSON),authenticatorData:enc(reg?r.getAuthenticatorData():r.authenticatorData)};if(reg){b.publicKey=enc(r.getPublicKey());b.algorithm=r.getPublicKeyAlgorithm()}else b.signature=enc(r.signature);await post(p+'-finish',b);location.href=home}catch(e){msg.textContent=e.message}}</script></html>`,{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store'}})}

const APP_VERSION="3.28.1";
// Discord administrator and instructor sessions: fixed 90-day lifetime.
const DISCORD_SESSION_SECONDS = 90 * 24 * 60 * 60;
const DISCORD_SESSION_MS = DISCORD_SESSION_SECONDS * 1000;


const APP_CHANGELOG=["教官アカウント承認時のランク指定を手入力から選択方式に変更","既存の未連携教官のランクを初期選択に反映"];

// v3.26.0: authenticated written examination, versioned question bank and attempt snapshots.
const ACADEMIC_EXAM_IMPORTED328={"enabled":false,"minutes":30,"pass_score":80,"shuffle_questions":false,"shuffle_choices":false,"questions":[{"type":"essay","text":"GZゾーン(グリーンゾーン)となっている場所を6つ以上答えよ。また、Redゾーン(レッドゾーン)とはどんな場所かを簡潔に説明せよ。","points":10,"rubric":""},{"type":"essay","text":"2.1 政府所有物の損壊のように2の項目は違反行為についてが該当するものであるが、2.5,2.6,2.7については注意して付与する必要がある。それは何故かそれぞれの違反行為の名称について明らかにした上で、理由を簡潔に説明しなさい。","points":10,"rubric":""},{"type":"essay","text":"違反者と荒らしについて簡潔に説明しなさい","points":10,"rubric":""},{"type":"essay","text":"ある警察官が救急箱を買うために自家用車で病院を訪れた。その際にギャングの方から「おい！捕まえてみろ！おら違反ついてるぞ！捕まってやるよ！」としつこくいってきた。この状況でこの警察官がとるべき適切な対応について分かりやすく簡潔に説明しなさい。","points":10,"rubric":""},{"type":"essay","text":"警察官が付与することができる違反1〜3の名称とそれぞれの収監時間について答えなさい。また、付与する違反が1.7,1.8,2.1,3.1,3.2,3.3の場合、合計収監時間は何分か答えなさい。","points":10,"rubric":""},{"type":"multi","text":"病院周辺の道路にて危険運転を繰り返し、VDMを行なっている者がいた。警察官はテーザーで違反者を下車させ対応を行なった。この時に警察官が付与する違反として正しくないものを全て選びなさい。","points":10,"choices":["1.4","1.7","1.8","1.12","2.4","3.2","3.4","3.6"],"correct":[],"rubric":""},{"type":"essay","text":"1.6に関して正式な違反の名称を答えなさい。また、具体的にどんな場面で付与するのか説明しなさい。","points":10,"rubric":""},{"type":"essay","text":"職務質問の際に書類提示を拒否された。その際に自動的につけられる違反の番号と名称をそれぞれ答えなさい。また、書類提示拒否以外にもこの違反を付与する場合がある。それはどんな場合か答えなさい。","points":10,"rubric":""},{"type":"essay","text":"市内巡回業務中、院内でVC乱用をしている者がいた。警察官が警告を出しているにも関わらず、音楽を流し続けていた。この時、警察官が付与する違反を全て答えなさい。(省略番号可)また、合計収監時間を答えなさい。","points":10,"rubric":""},{"type":"multi","text":"警察官としての立ち振る舞いとして適切なものを全て選びなさい。","points":10,"choices":["画面録画は原則1〜2日保存をする。","市内巡回や指名手配ジョブを終えて使用した警察車両は海に捨てる","管理者(アドミンさん)が不在の場合、警察官は自分達が対応できる他機関からの要請を対応してもよい","警察官が職務質問をする際に、逃げそうだと感じた為、追跡装置を装着した"],"correct":[],"rubric":""},{"type":"feedback","text":"最後にゲーム内の名前とテストに関する感想等あれば箇条書きでも大丈夫なので記入をお願いします。","points":0}]};
const writtenExamDbReady326=new WeakSet();
const writtenExamProgramsReady326=new WeakSet();
async function ensureWrittenExam326(env){
  if(writtenExamDbReady326.has(env.DB))return;
  await env.DB.batch([
    env.DB.prepare("CREATE TABLE IF NOT EXISTS written_exam_settings326(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL DEFAULT 0,config_json TEXT NOT NULL DEFAULT '{}',updated_at INTEGER NOT NULL DEFAULT 0,updated_by TEXT NOT NULL DEFAULT '')"),
    env.DB.prepare("INSERT OR IGNORE INTO written_exam_settings326(id) VALUES(1)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS violation_exam_settings327(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL DEFAULT 0,config_json TEXT NOT NULL DEFAULT '{}',updated_at INTEGER NOT NULL DEFAULT 0,updated_by TEXT NOT NULL DEFAULT '')"),
    env.DB.prepare("INSERT OR IGNORE INTO violation_exam_settings327(id) VALUES(1)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS academic_exam_settings328(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL DEFAULT 0,config_json TEXT NOT NULL DEFAULT '{}',updated_at INTEGER NOT NULL DEFAULT 0,updated_by TEXT NOT NULL DEFAULT '')"),
    env.DB.prepare("INSERT OR IGNORE INTO academic_exam_settings328(id,config_json,updated_by) VALUES(1,?,?)").bind(JSON.stringify(ACADEMIC_EXAM_IMPORTED328),"Microsoft Formsから移行（未公開）"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS written_exam_attempts326(reservation_id INTEGER PRIMARY KEY,training_id INTEGER NOT NULL,trainee_key TEXT NOT NULL,config_revision INTEGER NOT NULL,snapshot_json TEXT NOT NULL,pass_score INTEGER NOT NULL,minutes INTEGER NOT NULL,status TEXT NOT NULL,answers_json TEXT NOT NULL DEFAULT '{}',grades_json TEXT NOT NULL DEFAULT '{}',score INTEGER,authorized_at INTEGER NOT NULL,authorized_by TEXT NOT NULL,started_at INTEGER NOT NULL DEFAULT 0,deadline_at INTEGER NOT NULL DEFAULT 0,submitted_at INTEGER NOT NULL DEFAULT 0,graded_at INTEGER NOT NULL DEFAULT 0,graded_by TEXT NOT NULL DEFAULT '',revision INTEGER NOT NULL DEFAULT 0,submission_reason TEXT NOT NULL DEFAULT '',leave_count INTEGER NOT NULL DEFAULT 0,last_left_at INTEGER NOT NULL DEFAULT 0,exam_kind TEXT NOT NULL DEFAULT 'recruitment')"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS written_exam_attempts326_status ON written_exam_attempts326(status,authorized_at)")
  ]);
  const cols=(await env.DB.prepare('PRAGMA table_info(written_exam_attempts326)').all()).results||[];
  if(!cols.some(c=>c.name==='exam_kind')){
    try{await env.DB.prepare("ALTER TABLE written_exam_attempts326 ADD COLUMN exam_kind TEXT NOT NULL DEFAULT 'recruitment'").run()}
    catch(e){const again=(await env.DB.prepare('PRAGMA table_info(written_exam_attempts326)').all()).results||[];if(!again.some(c=>c.name==='exam_kind'))throw e}
  }
  writtenExamDbReady326.add(env.DB);
}
const writtenExamDefault326=()=>({enabled:false,minutes:30,pass_score:80,shuffle_questions:true,shuffle_choices:true,questions:[]});
function writtenExamParse326(value,fallback){try{const v=JSON.parse(value);return v===null?fallback:v}catch(_){return fallback}}
function writtenExamText326(v,max){return typeof v==='string'?v.trim().slice(0,max):''}
function writtenExamActor326(a){return String(a?.name||a?.display_name||a?.username||'教官')+' (#'+Number(a?.id||0)+')'}
function isAcademicTestTitle328(v){const s=String(v||'').trim();return (s.includes('学科')&&(s.includes('テスト')||s.includes('試験')))||s.includes('中間試験');}
function writtenExamKind327(title){return isViolationTestTitle(title)?'violation':isFinalEmploymentExamTitle(title)?'recruitment':isAcademicTestTitle328(title)?'academic':null;}
function writtenExamLabel327(kind){return kind==='violation'?'違反テスト':kind==='academic'?'学科テスト':'本採用筆記試験';}
function writtenExamSettingsTable327(kind){if(kind==='violation')return 'violation_exam_settings327';if(kind==='recruitment')return 'written_exam_settings326';if(kind==='academic')return 'academic_exam_settings328';throw Error('invalid exam kind');}
async function writtenExamSettings326(env,kind='recruitment'){
  const r=await env.DB.prepare('SELECT revision,config_json,updated_at,updated_by FROM '+writtenExamSettingsTable327(kind)+' WHERE id=1').first();
  return {revision:Number(r?.revision||0),config:{...writtenExamDefault326(),...writtenExamParse326(r?.config_json,{})},updated_at:Number(r?.updated_at||0),updated_by:String(r?.updated_by||'')};
}
function validateWrittenExam326(input){
  if(!input||typeof input!=='object')throw Error('設定が不正です');
  const minutes=Number(input.minutes),pass_score=Number(input.pass_score);
  if(!Number.isInteger(minutes)||minutes<1||minutes>180)throw Error('制限時間は1〜180分で設定してください');
  if(!Number.isInteger(pass_score)||pass_score<1||pass_score>100)throw Error('合格点は1〜100点で設定してください');
  if(!Array.isArray(input.questions)||input.questions.length>60)throw Error('問題は60問以内で登録してください');
  const questions=input.questions.map((q,index)=>{
    const n=index+1, text=writtenExamText326(q?.text,1200),points=Number(q?.points);
    if(!text)throw Error('第'+n+'問：問題文を入力してください');
    if(q.type==='feedback')return {type:'feedback',text,points:0};
    if(!Number.isInteger(points)||points<1||points>100)throw Error('第'+n+'問：配点は1〜100の整数です');
    if(q.type==='multi'){
      if(!Array.isArray(q.choices)||q.choices.length<2||q.choices.length>12)throw Error('第'+n+'問：複数選択肢は2〜12個です');
      const choices=q.choices.map(x=>writtenExamText326(x,400));
      if(choices.some(x=>!x)||new Set(choices).size!==choices.length)throw Error('第'+n+'問：空欄や重複した選択肢を修正してください');
      const correct=q.correct;
      if(!Array.isArray(correct)||correct.some(v=>!Number.isInteger(v)||v<0||v>=choices.length)||new Set(correct).size!==correct.length)throw Error('第'+n+'問：正解の選択が不正です');
      return {type:'multi',text,points,choices,correct:correct.slice().sort((a,b)=>a-b),rubric:writtenExamText326(q.rubric,1600)};
    }
    if(q.type==='choice'){
      if(!Array.isArray(q.choices)||q.choices.length<2||q.choices.length>6)throw Error('第'+n+'問：選択肢は2〜6個です');
      const choices=q.choices.map(x=>writtenExamText326(x,400)),correct=Number(q.correct);
      if(choices.some(x=>!x)||new Set(choices).size!==choices.length)throw Error('第'+n+'問：空欄や重複した選択肢を修正してください');
      if(!Number.isInteger(correct)||correct<0||correct>=choices.length)throw Error('第'+n+'問：正解を選択してください');
      return {type:'choice',text,points,choices,correct};
    }
    if(q.type==='essay')return {type:'essay',text,points,rubric:writtenExamText326(q.rubric,1600)};
    throw Error('第'+n+'問：出題形式が不正です');
  });
  if(input.enabled===true&&!questions.some(q=>q.points>0))throw Error('公開するには1問以上登録してください');
  return {enabled:input.enabled===true,minutes,pass_score,shuffle_questions:input.shuffle_questions===true,shuffle_choices:input.shuffle_choices===true,questions};
}
function writtenExamShuffle326(array){
  const a=array.slice();
  for(let i=a.length-1;i>0;i--){
    const b=new Uint32Array(1);crypto.getRandomValues(b);const j=b[0]%(i+1);
    [a[i],a[j]]=[a[j],a[i]];
  }
  return a;
}
function writtenExamSnapshot326(config){
  const scored=config.questions.filter(q=>q.type!=='feedback'),feedback=config.questions.filter(q=>q.type==='feedback');
  const ordered=[...(config.shuffle_questions?writtenExamShuffle326(scored):scored),...feedback];
  return ordered.map((q,i)=>{
    const question={id:'q'+(i+1),type:q.type,text:q.text,points:q.points};
    if(q.type==='choice'||q.type==='multi'){
      let options=q.choices.map((text,index)=>({text,original:index}));
      if(config.shuffle_choices)options=writtenExamShuffle326(options);
      question.choices=options.map(x=>x.text);
      if(q.type==='multi'){question.correct=options.map((x,i)=>(q.correct||[]).includes(x.original)?i:-1).filter(i=>i>=0);question.rubric=q.rubric||'';}
      else question.correct=options.findIndex(x=>x.original===q.correct);
    }else question.rubric=q.rubric||'';
    return question;
  });
}
function writtenExamCleanAnswers326(snapshot,input){
  if(!input||typeof input!=='object'||Array.isArray(input))throw Error('回答データが不正です');
  const answers={};
  for(const q of snapshot){
    if(!Object.prototype.hasOwnProperty.call(input,q.id))continue;
    const v=input[q.id];
    if(q.type==='choice'){
      if(v===null||v==='')continue;
      if(!Number.isInteger(v)||v<0||v>=q.choices.length)throw Error('選択肢が不正です');
      answers[q.id]=v;
    }else if(q.type==='multi'){
      if(!Array.isArray(v)||v.some(x=>!Number.isInteger(x)||x<0||x>=q.choices.length)||new Set(v).size!==v.length)throw Error('複数選択肢が不正です');
      answers[q.id]=v.slice().sort((a,b)=>a-b);
    }else{
      if(typeof v!=='string'||v.length>2000)throw Error('記述回答は2000文字以内です');
      answers[q.id]=v;
    }
  }
  return answers;
}
function writtenExamScore326(snapshot,answers,essayGrades){
  const grades={};let earned=0,total=0,needsReview=false;
  for(const q of snapshot){
    if(q.type==='feedback')continue;
    total+=q.points;
    if(q.type==='choice')grades[q.id]=answers[q.id]===q.correct?q.points:0;
    else if(q.type==='multi'&&q.correct?.length){const a=answers[q.id]||[];grades[q.id]=a.length===q.correct.length&&q.correct.every(i=>a.includes(i))?q.points:0;}
    else{
      const g=essayGrades?.[q.id];
      if(!Number.isInteger(g)||g<0||g>q.points){needsReview=true;continue}
      grades[q.id]=g;
    }
    earned+=grades[q.id];
  }
  return {grades,earned,total,score:needsReview?null:(total?Math.round(earned*100/total):0),needsReview};
}
async function writtenExamReservation326(env,id){
  return await env.DB.prepare("SELECT r.id,r.training_id,r.discord_id,r.player_name,r.status,r.assigned_instructor,r.exam_result,r.exam_score,COALESCE(t.title,'') title FROM reservations r JOIN trainings t ON t.id=r.training_id WHERE r.id=?").bind(id).first();
}
async function writtenExamAttempt326(env,id){
  return await env.DB.prepare("SELECT * FROM written_exam_attempts326 WHERE reservation_id=?").bind(id).first();
}
function writtenExamKey326(s){return String(s||'').trim().toLowerCase()}
async function writtenExamInstructorName326(env,actor){
  if(!actor)return '';
  if(actor.role==='owner')return '';
  if(actor.username){
    const r=await env.DB.prepare("SELECT i.name FROM instructors i JOIN admin_accounts a ON a.discord_user_id=i.discord_user_id WHERE a.id=? AND a.active=1").bind(actor.id).first();
    return String(r?.name||'');
  }
  return String(actor.name||'');
}
async function writtenExamCanManage326(env,actor,reservation){
  if(actor?.role==='owner')return true;
  if(actor?.role!=='instructor')return false;
  const name=writtenExamKey326(await writtenExamInstructorName326(env,actor));
  return !!name&&name===writtenExamKey326(reservation?.assigned_instructor);
}
async function writtenExamEligible326(env,profile,reservation){
  if(!profile||!reservation||!writtenExamKind327(reservation.title))return false;
  const key=String(profile.discord_id||profile.login_name||profile.player_name||'').trim();
  if(!key||writtenExamKey326(key)!==writtenExamKey326(reservation.discord_id))return false;
  if(reservation.status!=='reserved')return false;
  if(!writtenExamProgramsReady326.has(env.DB)){await ensureTrainingPrograms(env);writtenExamProgramsReady326.add(env.DB);}
  const p=await env.DB.prepare("SELECT p.training_id,p.id AS program_id,COALESCE(p.sort_order,0) sort_order FROM training_programs p JOIN trainings t ON t.id=p.training_id WHERE COALESCE(p.active,1)=1 AND NOT EXISTS (SELECT 1 FROM reservations r WHERE r.training_id=p.training_id AND r.status='completed' AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))) ORDER BY COALESCE(p.sort_order,0),p.id LIMIT 1").bind(key).first();
  if(Number(p?.training_id)!==Number(reservation.training_id))return false;
  const prior=await env.DB.prepare("SELECT r.id FROM training_programs p JOIN reservations r ON r.training_id=p.training_id WHERE COALESCE(p.active,1)=1 AND (COALESCE(p.sort_order,0) < ? OR (COALESCE(p.sort_order,0)=? AND p.id<?)) AND r.status='completed' AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?)) ORDER BY COALESCE(p.sort_order,0) DESC,p.id DESC,r.id DESC LIMIT 1").bind(p.sort_order,p.sort_order,p.program_id,key).first();
  if(prior&&Number(prior.id)>=Number(reservation.id))return false;
  const latest=await env.DB.prepare("SELECT id FROM reservations WHERE training_id=? AND lower(trim(COALESCE(discord_id,'')))=lower(trim(?)) ORDER BY id DESC LIMIT 1").bind(reservation.training_id,key).first();
  return Number(latest?.id)===Number(reservation.id);
}
async function writtenExamFinish326(env,attempt,answers,reason){
  if(attempt.status!=='in_progress')return attempt;
  const now=Date.now();
  const expired=now>=Number(attempt.deadline_at);
  if(reason==='timeout'&&!expired)return attempt;
  const snapshot=writtenExamParse326(attempt.snapshot_json,[]);
  // After expiry, accept only answers already stored before the deadline.
  const clean=writtenExamCleanAnswers326(snapshot,expired?writtenExamParse326(attempt.answers_json,{}):answers);
  const result=writtenExamScore326(snapshot,clean,{});
  const status=result.needsReview?'submitted':'graded';
  const updated=await env.DB.prepare("UPDATE written_exam_attempts326 SET answers_json=?,grades_json=?,score=?,status=?,submitted_at=?,graded_at=?,graded_by=?,submission_reason=?,revision=revision+1 WHERE reservation_id=? AND status='in_progress' AND revision=?").bind(JSON.stringify(clean),JSON.stringify(result.grades),result.score,status,expired?Number(attempt.deadline_at):now,result.needsReview?0:now,result.needsReview?'':'自動採点',expired?'timeout':'submitted',attempt.reservation_id,attempt.revision).run();
  const latest=await writtenExamAttempt326(env,attempt.reservation_id);
  if(!Number(updated?.meta?.changes||0)&&latest?.status==='in_progress')return latest;
  return latest;
}
async function writtenExamExpire326(env,attempt){
  if(attempt?.status==='in_progress'&&Date.now()>=Number(attempt.deadline_at)){
    for(let i=0;i<3&&attempt?.status==='in_progress';i++)attempt=await writtenExamFinish326(env,attempt,{},'timeout');
  }
  return attempt;
}
async function runWrittenExamTimeouts326(env,limit=10){
  await ensureWrittenExam326(env);
  const rows=(await env.DB.prepare("SELECT w.* FROM written_exam_attempts326 w JOIN reservations r ON r.id=w.reservation_id WHERE w.status='in_progress' AND w.deadline_at<=? AND r.status='reserved' ORDER BY w.deadline_at LIMIT ?").bind(Date.now(),Math.min(10,Math.max(1,Number(limit)||10))).all()).results||[];
  for(const attempt of rows){try{await writtenExamExpire326(env,attempt)}catch(e){console.error('written exam timeout',attempt.reservation_id,String(e))}}
}
function writtenExamPublic326(attempt){
  if(!attempt)return {status:'not_authorized',server_now:Date.now()};
  const snapshot=writtenExamParse326(attempt.snapshot_json,[]);
  const active=attempt.status==='in_progress';
  const completed=attempt.status==='submitted'||attempt.status==='graded';
  return {status:attempt.status,minutes:attempt.minutes,pass_score:attempt.pass_score,question_count:snapshot.length,server_now:Date.now(),deadline_at:attempt.deadline_at,revision:attempt.revision,submitted_at:attempt.submitted_at,score:attempt.status==='graded'?attempt.score:null,passed:attempt.status==='graded'?Number(attempt.score)>=Number(attempt.pass_score):null,submission_reason:completed?attempt.submission_reason:null,questions:active?snapshot.map(q=>({id:q.id,type:q.type,text:q.text,points:q.points,...(['choice','multi'].includes(q.type)?{choices:q.choices}:{})})):[],answers:active?writtenExamParse326(attempt.answers_json,{}):{}};
}
function writtenExamAdminResult326(attempt){
  if(!attempt)return {status:'not_authorized'};
  const snapshot=writtenExamParse326(attempt.snapshot_json,[]);
  const finished=['submitted','graded'].includes(attempt.status);
  return {status:attempt.status,minutes:attempt.minutes,pass_score:attempt.pass_score,score:attempt.score,question_count:snapshot.length,authorized_at:attempt.authorized_at,authorized_by:attempt.authorized_by,started_at:attempt.started_at,deadline_at:attempt.deadline_at,submitted_at:attempt.submitted_at,graded_at:attempt.graded_at,graded_by:attempt.graded_by,submission_reason:attempt.submission_reason,leave_count:Number(attempt.leave_count||0),last_left_at:Number(attempt.last_left_at||0),revision:attempt.revision,questions:finished?snapshot:[],answers:finished?writtenExamParse326(attempt.answers_json,{}):{},grades:finished?writtenExamParse326(attempt.grades_json,{}):{}};
}
async function writtenExamRoute326(request,env,path,method,getAdminAccount){
  const url=new URL(request.url);
  const admin=path==='/admin/written-exam'||path.startsWith('/api/admin/written-exam');
  const requestedKind=url.searchParams.get('kind')||'recruitment';
  if(!['recruitment','violation','academic'].includes(requestedKind))return json({error:'試験区分が不正です'},400);
  const requestedLabel=writtenExamLabel327(requestedKind);
  const actor=admin?await getAdminAccount():null;
  const profile=!admin?await getTraineeSession(request,env):null;
  if(admin&&!actor)return path.startsWith('/api/')?json({error:'教官としてログインしてください'},401):Response.redirect(url.origin+'/admin',302);
  if(!admin&&!profile)return path.startsWith('/api/')?json({error:'研修生としてログインしてください'},401):Response.redirect(url.origin+'/trainee',302);
  if(method!=='GET'&&request.headers.get('origin')!==url.origin)return json({error:'不正なリクエストです'},403);
  if(method!=='GET'&&!String(request.headers.get('content-type')||'').includes('application/json'))return json({error:'JSONが必要です'},415);
  if(Number(request.headers.get('content-length')||0)>1000000)return json({error:'データが大きすぎます'},413);
  await ensureWrittenExam326(env);
  if(path==='/admin/written-exam'&&method==='GET'){
    const r=html(requestedLabel+' 管理',writtenExamAdminBody326(actor.role==='owner'&&!url.searchParams.has('reservation')).replace('<h1>本採用筆記試験 管理</h1>','<h1>'+requestedLabel+' 管理</h1>'),WRITTEN_EXAM_ADMIN_SCRIPT326);r.headers.set('cache-control','private, no-store');return r;
  }
  if(path==='/trainee/written-exam'&&method==='GET'){
    const r=html(requestedLabel,WRITTEN_EXAM_TRAINEE_BODY326.replace('<h1>本採用筆記試験</h1>','<h1>'+requestedLabel+'</h1>'),WRITTEN_EXAM_TRAINEE_SCRIPT326);r.headers.set('cache-control','private, no-store');return r;
  }
  if(path==='/api/admin/written-exam/settings'){
    if(actor.role!=='owner')return json({error:'システム管理者のみ変更できます'},403);
    if(method==='GET')return json(await writtenExamSettings326(env,requestedKind));
    if(method!=='PUT')return json({error:'method'},405);
    const b=await request.json().catch(()=>null);let config;
    try{config=validateWrittenExam326(b?.config)}catch(e){return json({error:e.message},400)}
    const revision=Number(b?.revision);
    if(!Number.isInteger(revision))return json({error:'設定画面を更新してください'},409);
    const r=await env.DB.prepare('UPDATE '+writtenExamSettingsTable327(requestedKind)+' SET config_json=?,revision=revision+1,updated_at=?,updated_by=? WHERE id=1 AND revision=?').bind(JSON.stringify(config),Date.now(),writtenExamActor326(actor),revision).run();
    if(!Number(r?.meta?.changes||0))return json({error:'他の管理者が更新済みです。再読み込みしてください'},409);
    return json(await writtenExamSettings326(env,requestedKind));
  }
  if(path==='/api/admin/written-exam/list'&&method==='GET'){
    await runWrittenExamTimeouts326(env);
    const instructor=actor.role==='owner'?'':writtenExamKey326(await writtenExamInstructorName326(env,actor));
    if(actor.role!=='owner'&&!instructor)return json({error:'担当教官を特定できません'},403);
    const rows=(await env.DB.prepare("SELECT r.id,r.player_name,r.status,r.assigned_instructor,t.title,w.status AS written_status,w.score,w.pass_score,w.authorized_at,w.submitted_at,w.graded_at FROM reservations r JOIN trainings t ON t.id=r.training_id LEFT JOIN written_exam_attempts326 w ON w.reservation_id=r.id WHERE (CASE WHEN instr(t.title,'違反')>0 AND instr(t.title,'テスト')>0 THEN 'violation' WHEN instr(t.title,'本採用')>0 AND instr(t.title,'試験')>0 THEN 'recruitment' WHEN (instr(t.title,'学科')>0 AND (instr(t.title,'テスト')>0 OR instr(t.title,'試験')>0)) OR instr(t.title,'中間試験')>0 THEN 'academic' ELSE '' END)=? AND (r.status='reserved' OR w.reservation_id IS NOT NULL) AND (?=1 OR lower(trim(COALESCE(r.assigned_instructor,'')))=?) ORDER BY CASE WHEN r.status='reserved' THEN 0 ELSE 1 END,r.id DESC LIMIT 150").bind(requestedKind,actor.role==='owner'?1:0,instructor).all()).results||[];
    return json({rows,kind:requestedKind,enabled:(await writtenExamSettings326(env,requestedKind)).config.enabled});
  }
  const id=Number(url.searchParams.get('reservation')||0);
  if(!Number.isSafeInteger(id)||id<=0)return json({error:'対象の予約を選択してください'},400);
  const reservation=await writtenExamReservation326(env,id);
  const kind=writtenExamKind327(reservation?.title);
  if(!reservation||!kind)return json({error:'対象の試験予約が見つかりません'},404);
  let attempt=await writtenExamAttempt326(env,id);
  if(attempt&&(Number(attempt.training_id)!==Number(reservation.training_id)||attempt.trainee_key!==writtenExamKey326(reservation.discord_id)||String(attempt.exam_kind||'recruitment')!==kind))return json({error:'受験記録と予約情報が一致しません。管理者に確認してください'},409);
  if(admin){
    if(!(await writtenExamCanManage326(env,actor,reservation)))return json({error:'担当教官または管理者のみ操作できます'},403);
    attempt=await writtenExamExpire326(env,attempt);
    if(path==='/api/admin/written-exam/attempt'&&method==='GET'){
      const settings=await writtenExamSettings326(env,kind);
      return json({kind,reservation,attempt:writtenExamAdminResult326(attempt),published:settings.config.enabled,question_count:settings.config.questions.length});
    }
    if(path==='/api/admin/written-exam/authorize'&&method==='POST'){
      if(reservation.status!=='reserved'||!String(reservation.assigned_instructor||'').trim())return json({error:'予約を確定し、担当教官を設定してください'},409);
      if(attempt)return json({error:'この予約の受験は既に許可済みです'},409);
      const {config,revision}=await writtenExamSettings326(env,kind);
      if(!config.enabled||!config.questions.length)return json({error:'問題が未公開です。管理者が問題を設定してください'},409);
      const snapshot=writtenExamSnapshot326(config);
      const r=await env.DB.prepare("INSERT OR IGNORE INTO written_exam_attempts326(reservation_id,training_id,trainee_key,config_revision,snapshot_json,pass_score,minutes,status,authorized_at,authorized_by,exam_kind) VALUES(?,?,?,?,?,?,?,'authorized',?,?,?)").bind(id,reservation.training_id,writtenExamKey326(reservation.discord_id),revision,JSON.stringify(snapshot),config.pass_score,config.minutes,Date.now(),writtenExamActor326(actor),kind).run();
      if(!Number(r?.meta?.changes||0))return json({error:'既に受験許可済みです'},409);
      return json({ok:true,attempt:writtenExamAdminResult326(await writtenExamAttempt326(env,id))});
    }
    if(path==='/api/admin/written-exam/grade'&&method==='POST'){
      if(!attempt||attempt.status!=='submitted')return json({error:'提出済み・未採点の試験のみ採点できます'},409);
      const b=await request.json().catch(()=>({}));
      const revision=Number(b.revision);
      if(revision!==attempt.revision)return json({error:'試験が更新されました。再読み込みしてください'},409);
      const snapshot=writtenExamParse326(attempt.snapshot_json,[]),answers=writtenExamParse326(attempt.answers_json,{});
      const grades=b.grades||{};
      if(snapshot.some(q=>(q.type==='essay'||(q.type==='multi'&&!q.correct?.length))&&(!Number.isInteger(grades[q.id])||grades[q.id]<0||grades[q.id]>q.points)))return json({error:'すべての手動採点問題の得点を配点の範囲で入力してください'},400);
      const result=writtenExamScore326(snapshot,answers,grades);
      if(result.needsReview)return json({error:'採点が完了していません'},400);
      const r=await env.DB.prepare("UPDATE written_exam_attempts326 SET grades_json=?,score=?,status='graded',graded_at=?,graded_by=?,revision=revision+1 WHERE reservation_id=? AND status='submitted' AND revision=?").bind(JSON.stringify(result.grades),result.score,Date.now(),writtenExamActor326(actor),id,attempt.revision).run();
      if(!Number(r?.meta?.changes||0))return json({error:'他の教官が採点済みです'},409);
      return json({ok:true,attempt:writtenExamAdminResult326(await writtenExamAttempt326(env,id))});
    }
    return json({error:'not found'},404);
  }
  const key=writtenExamKey326(profile.discord_id||profile.login_name||profile.player_name);
  if(!key||key!==writtenExamKey326(reservation.discord_id)||attempt&&key!==attempt.trainee_key)return json({error:'この予約は本人のものではありません'},403);
  if(path==='/api/trainee/written-exam/attempt'&&method==='GET'){
    if(attempt?.status==='in_progress'&&!(await writtenExamEligible326(env,profile,reservation)))return json({error:'現在受講可能な研修ではありません'},409);
    if(reservation.status!=='reserved'&&!['submitted','graded'].includes(attempt?.status))return json({error:'受験可能な予約ではありません'},409);
    attempt=await writtenExamExpire326(env,attempt);
    return json({kind,reservation:{id,title:reservation.title,status:reservation.status},attempt:writtenExamPublic326(attempt)});
  }
  if(path==='/api/trainee/written-exam/start'){
    await resetExpiredTrainingCycles(env,Number(profile.id||0));
    const refreshed=await writtenExamReservation326(env,id);
    if(!refreshed||refreshed.status!=='reserved')return json({error:'現在受験できる予約ではありません'},409);
  }
  if(!(await writtenExamEligible326(env,profile,reservation)))return json({error:'現在の研修として受験できる確定済み予約ではありません'},409);
  if(!attempt)return json({error:'担当教官の受験許可をお待ちください'},409);
  attempt=await writtenExamExpire326(env,attempt);
  if(path==='/api/trainee/written-exam/start'&&method==='POST'){
    if(attempt.status==='authorized'){
      if(await getBlockingSurveyForTrainee(env,key))return json({error:'前回の研修アンケートに回答してください'},409);
      const now=Date.now();
      await env.DB.prepare("UPDATE written_exam_attempts326 SET status='in_progress',started_at=?,deadline_at=?,revision=revision+1 WHERE reservation_id=? AND status='authorized' AND revision=?").bind(now,now+attempt.minutes*60000,id,attempt.revision).run();
      attempt=await writtenExamAttempt326(env,id);
    }
    return json({attempt:writtenExamPublic326(attempt)});
  }
  if(path==='/api/trainee/written-exam/leave'&&method==='POST'){
    if(attempt.status==='in_progress')await env.DB.prepare("UPDATE written_exam_attempts326 SET leave_count=leave_count+1,last_left_at=? WHERE reservation_id=? AND status='in_progress' AND deadline_at>?").bind(Date.now(),id,Date.now()).run();
    return json({ok:true});
  }
  if(path==='/api/trainee/written-exam/answer'&&method==='PUT'){
    if(attempt.status!=='in_progress')return json({attempt:writtenExamPublic326(attempt)});
    const b=await request.json().catch(()=>({}));let answers;
    try{answers=writtenExamCleanAnswers326(writtenExamParse326(attempt.snapshot_json,[]),b.answers)}catch(e){return json({error:e.message},400)}
    if(Number(b.revision)!==attempt.revision)return json({error:'回答が別の端末で更新されました。画面を再読み込みしてください',attempt:writtenExamPublic326(attempt)},409);
    const now=Date.now();
    const r=await env.DB.prepare("UPDATE written_exam_attempts326 SET answers_json=?,revision=revision+1 WHERE reservation_id=? AND status='in_progress' AND revision=? AND deadline_at>?").bind(JSON.stringify(answers),id,attempt.revision,now).run();
    const latest=await writtenExamExpire326(env,await writtenExamAttempt326(env,id));
    if(!Number(r?.meta?.changes||0)&&latest.status==='in_progress')return json({error:'回答が更新されました。再読み込みしてください',attempt:writtenExamPublic326(latest)},409);
    return json({attempt:writtenExamPublic326(latest)});
  }
  if(path==='/api/trainee/written-exam/submit'&&method==='POST'){
    if(attempt.status!=='in_progress')return json({attempt:writtenExamPublic326(attempt)});
    const b=await request.json().catch(()=>({}));let answers;
    try{answers=writtenExamCleanAnswers326(writtenExamParse326(attempt.snapshot_json,[]),b.answers)}catch(e){return json({error:e.message},400)}
    if(Number(b.revision)!==attempt.revision)return json({error:'回答が更新されました。再読み込みしてください',attempt:writtenExamPublic326(attempt)},409);
    const result=await writtenExamFinish326(env,attempt,answers,'submitted');
    if(result.status==='in_progress')return json({error:'回答が更新されました。再度提出してください',attempt:writtenExamPublic326(result)},409);
    return json({attempt:writtenExamPublic326(result)});
  }
  return json({error:'not found'},404);
}

const WRITTEN_EXAM_TRAINEE_BODY326="<style>.we326{max-width:760px;margin:auto;padding:12px 12px 36px}\n.we326 .weHeader{background:#102b46;color:#fff;padding:18px;border-radius:12px;margin:0 0 12px}\n.we326 .weHeader .weKicker{font-size:12px;color:#d4e3f3;font-weight:800}\n.we326 .weHeader h1{font-size:24px;margin:7px 0;color:#fff;line-height:1.35}\n.we326 .weHeader a{color:#fff;text-decoration:none;font-weight:800;font-size:13px}\n.we326 .wePanel{background:#fff;border:1px solid #cedbe8;padding:16px;border-radius:12px;margin:11px 0;color:#142c46}\n.we326 h2{font-size:19px;margin:0 0 12px;color:#173d67}\n.we326 h3{font-size:15px;margin:0 0 8px;color:#173d67}\n.we326 .weMuted{color:#526579;font-size:13px;line-height:1.6}\n.we326 .weError{background:#fff2f0;color:#a72d22;border:1px solid #f1c2bc;padding:10px;border-radius:8px;white-space:pre-wrap}\n.we326 .weSuccess{background:#edf7ee;color:#176e38;border:1px solid #bfe1c6;padding:10px;border-radius:8px}\n.we326 .weRow{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n.we326 .weGrid{display:grid;grid-template-columns:1fr 1fr;gap:10px}\n.we326 .weField{display:block;margin:10px 0;font-size:13px;font-weight:800;color:#354d66}\n.we326 .weField input,.we326 .weField textarea,.we326 .weField select{display:block;width:100%;margin-top:5px;padding:10px;border:1px solid #c9d7e5;border-radius:8px;background:#fff;color:#132e4c;font-size:16px;min-height:42px;box-sizing:border-box}\n.we326 .weField textarea{resize:vertical;min-height:85px;white-space:pre-wrap}\n.we326 .weCheck{display:flex;align-items:center;gap:8px;font-size:14px;cursor:pointer;margin:6px 0}\n.we326 .weCheck input,.we326 .weOption input{width:20px!important;height:20px!important;min-height:0!important;flex:none;margin:0;accent-color:#164f92}\n.we326 .weQuestion{padding:14px;border:1px solid #d6e2ec;border-radius:10px;margin:11px 0;background:#f8fbff;overflow-wrap:anywhere;min-width:0}\n.we326 .weOption{display:flex;gap:9px;align-items:flex-start;border:1px solid #d2deea;background:#fff;border-radius:9px;margin:7px 0;padding:11px;font-size:15px;line-height:1.55;color:#16344f;cursor:pointer;white-space:pre-wrap;overflow-wrap:anywhere}\n.we326 .weOption:has(input:checked){border-color:#164f92;background:#eaf3ff}\n.we326 .wePrompt{white-space:pre-wrap;font-size:16px;line-height:1.6;margin:10px 0;color:#142c46}\n.we326 .weTimer{position:sticky;top:0;z-index:10;background:#102b46;color:#fff;border-radius:10px;padding:12px 14px;display:flex;align-items:center;justify-content:space-between;box-shadow:0 4px 12px #142c4622;gap:10px;flex-wrap:wrap}\n.we326 .weClock{font-size:22px;font-weight:900;font-variant-numeric:tabular-nums}\n.we326 .weScore{font-size:32px;font-weight:900;color:#173d67;font-variant-numeric:tabular-nums}\n.we326 .weQuestionHead{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}\n.we326 .weTag{font-size:11px;border-radius:15px;background:#e8f0f9;color:#173d67;padding:4px 8px;font-weight:800}\n.we326 .weFull{width:100%;display:block;text-align:center}\n.we326 .weListItem{border:1px solid #d6e2ec;border-radius:9px;padding:12px;margin:7px 0}\n.we326 .weListItem strong{overflow-wrap:anywhere}\n.we326 [hidden]{display:none!important}\n@media(max-width:480px){.we326{padding:8px 8px 24px}.we326 .wePanel{padding:12px}.we326 .weQuestion{padding:11px}.we326 .weHeader h1{font-size:21px}.we326 .weGrid{grid-template-columns:1fr 1fr}}\n</style><main class=\"we326\"><div class=\"weHeader\"><div class=\"weKicker\">LOMITA POLICE</div><h1>本採用筆記試験</h1><a href=\"/trainee\">← 戻る</a></div><div id=\"weMessage\" aria-live=\"polite\"></div><div id=\"weRoot\"><div class=\"wePanel\">読み込み中…</div></div></main>";
const WRITTEN_EXAM_TRAINEE_SCRIPT326="const WID=Number(new URLSearchParams(location.search).get('reservation')||0),ROOT=document.getElementById('weRoot'),MSG=document.getElementById('weMessage');\nlet examKind327=new URLSearchParams(location.search).get('kind')||'recruitment';if(!['recruitment','violation','academic'].includes(examKind327))examKind327='recruitment';\nconst examLabel327=()=>examKind327==='violation'?'違反テスト':examKind327==='academic'?'学科テスト':'本採用筆記試験';\nfunction setExamKind327(kind){if(['recruitment','violation','academic'].includes(kind))examKind327=kind;document.title=examLabel327();const h=document.querySelector('.weHeader h1');if(h)h.textContent=document.title;}\nconst escape326=s=>String(s??'').replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\nconst api326=async(action,method='GET',data=null)=>{\n const r=await fetch('/api/trainee/written-exam/'+action+'?reservation='+WID,{method,cache:'no-store',headers:{'content-type':'application/json'},...(data!==null?{body:JSON.stringify(data)}:{})});\n const d=await r.json().catch(()=>({}));if(!r.ok){const e=Error(d.error||'通信に失敗しました');e.payload=d;throw e}return d;\n};\nlet attempt=null,answers={},revision=0,dirty=false,busy=false,saveTimer=null,timer=null,clockOffset=0,ending=false,conflict=false;\nconst message326=(text='',error=false)=>{MSG.textContent=text;MSG.className=text?(error?'weError':'weSuccess'):''};\nfunction sync326(a,reset=true){\n attempt=a;revision=Number(a.revision||0);clockOffset=Number(a.server_now||Date.now())-Date.now();\n if(reset)answers={...(a.answers||{})};\n}\nconst status326={'not_authorized':'受験許可待ち',authorized:'受験可能',in_progress:'受験中',submitted:'採点待ち',graded:'採点済み'};\nfunction answered328(q){return q.type==='choice'?Number.isInteger(answers[q.id]):q.type==='multi'?Array.isArray(answers[q.id])&&answers[q.id].length>0:String(answers[q.id]||'').trim().length>0;}\nfunction progress326(){\n const el=document.getElementById('weProgress');if(!el||!attempt)return;\n const scored=attempt.questions.filter(q=>q.type!=='feedback');const n=scored.filter(q=>answered328(q)).length;\n el.textContent=n+' / '+scored.length+' 問回答';\n}\nfunction render326(){\n clearInterval(timer);clearTimeout(saveTimer);\n const a=attempt;\n if(!a){ROOT.innerHTML='<div class=\"wePanel\">読み込み中…</div>';return}\n if(a.status==='not_authorized'){ROOT.innerHTML='<div class=\"wePanel\"><h2>受験許可待ち</h2><p class=\"weMuted\">担当教官が受験を許可すると、試験を開始できます。</p><button class=\"btn primary weFull\" id=\"weReload\">再読み込み</button></div>';document.getElementById('weReload').onclick=load326;return}\n if(a.status==='authorized'){\n  ROOT.innerHTML='<div class=\"wePanel\"><span class=\"weTag\">受験可能</span><h2 style=\"margin-top:12px\">'+examLabel327()+'</h2><div class=\"weGrid\"><div><div class=\"weMuted\">問題数</div><strong>'+a.question_count+'問</strong></div><div><div class=\"weMuted\">制限時間</div><strong>'+a.minutes+'分</strong></div><div><div class=\"weMuted\">合格点</div><strong>'+a.pass_score+'点以上</strong></div><div><div class=\"weMuted\">満点</div><strong>100点</strong></div></div><p class=\"weMuted\">開始後は制限時間が進みます。途中で画面を閉じても時間は止まりません。回答は自動保存されます。受験中の画面切替は回数を記録します。</p><button class=\"btn primary weFull\" id=\"weStart\">試験を開始する</button></div>';\n  document.getElementById('weStart').onclick=async()=>{if(!confirm('試験を開始しますか？ 開始後は制限時間が進みます。'))return;const b=document.getElementById('weStart');b.disabled=true;try{sync326((await api326('start','POST',{})).attempt);render326()}catch(e){message326(e.message,true);b.disabled=false}};return;\n }\n if(a.status==='submitted'||a.status==='graded'){\n  const scored=a.status==='graded';\n  ROOT.innerHTML='<div class=\"wePanel\"><span class=\"weTag\">'+status326[a.status]+'</span><h2 style=\"margin-top:12px\">解答を提出しました</h2>'+(scored?'<div class=\"weScore\">'+escape326(a.score)+'点 / 100点</div><p class=\"'+(a.passed?'weSuccess':'weError')+'\">筆記試験基準：'+(a.passed?'到達':'未到達')+'（合格点 '+escape326(a.pass_score)+'点）</p>':'<p class=\"weMuted\">担当教官が手動採点を行います。</p>')+'<p class=\"weMuted\">'+examLabel327()+'の最終結果は教官が確定します。</p><button id=\"weReload\" class=\"btn small\">結果を更新</button> <a class=\"btn small\" href=\"/trainee\">ポータルへ</a></div>';\n  document.getElementById('weReload').onclick=load326;return;\n }\n if(a.status!=='in_progress'){ROOT.textContent='試験状態を確認してください。';return}\n ROOT.innerHTML='<div class=\"weTimer\"><div><div style=\"font-size:11px;color:#cbdcf1\">残り時間</div><div id=\"weClock\" class=\"weClock\">--:--</div></div><div id=\"weProgress\"></div></div><p id=\"weSaveStatus\" class=\"weMuted\" aria-live=\"polite\">回答は自動保存されます。</p>'+\n a.questions.map((q,i)=>'<section class=\"weQuestion\"><div class=\"weQuestionHead\"><strong>第'+(i+1)+'問</strong><span class=\"weTag\">'+(q.type==='feedback'?'採点対象外':q.points+'配点')+'</span></div><div class=\"wePrompt\">'+escape326(q.text)+'</div>'+\n  (q.type==='choice'||q.type==='multi'?q.choices.map((x,j)=>'<label class=\"weOption\"><input type=\"'+(q.type==='multi'?'checkbox':'radio')+'\" name=\"'+q.id+'\" data-id=\"'+q.id+'\" value=\"'+j+'\" '+((q.type==='multi'?(answers[q.id]||[]).includes(j):answers[q.id]===j)?'checked':'')+'><span>'+escape326(x)+'</span></label>').join(''):'<label class=\"weField\">'+(q.type==='feedback'?'感想（任意）':'記述回答')+'<textarea data-id=\"'+q.id+'\" maxlength=\"2000\" rows=\"5\" placeholder=\"回答を入力\">'+escape326(answers[q.id]||'')+'</textarea></label>')+'</section>').join('')+\n '<div class=\"wePanel\"><button class=\"btn primary weFull\" id=\"weSubmit\">解答を提出する</button><p class=\"weMuted\">提出後は回答を変更できません。</p></div>';\n ROOT.querySelectorAll('[data-id]').forEach(el=>{el.addEventListener(['radio','checkbox'].includes(el.type)?'change':'input',()=>{\n  if(el.type==='checkbox'){const id=el.dataset.id,v=Number(el.value),list=Array.isArray(answers[id])?answers[id]:[];answers[id]=el.checked?[...new Set([...list,v])]:list.filter(x=>x!==v);}else answers[el.dataset.id]=el.type==='radio'?Number(el.value):el.value;dirty=true;progress326();\n  const st=document.getElementById('weSaveStatus');if(st)st.textContent='保存待ち…';\n  clearTimeout(saveTimer);saveTimer=setTimeout(save326,350);\n })});\n document.getElementById('weSubmit').onclick=submit326;\n progress326();tick326();timer=setInterval(tick326,250);\n}\nasync function save326(){\n if(busy||!dirty||ending||conflict||attempt?.status!=='in_progress')return;\n busy=true;dirty=false;const snapshot={...answers};const st=document.getElementById('weSaveStatus');\n if(st)st.textContent='保存中…';\n try{\n  const d=await api326('answer','PUT',{answers:snapshot,revision});\n  if(d.attempt.status!=='in_progress'){sync326(d.attempt);render326();return}\n  sync326(d.attempt,false);if(st)st.textContent='保存済み';\n }catch(e){dirty=true;if(e.payload?.attempt&&e.payload.attempt.status==='in_progress')conflict=true;if(st)st.textContent=conflict?'別の端末から回答が更新されたため再読み込みが必要です。':'保存できませんでした。通信状態を確認してください。';message326(e.message,true);if(e.payload?.attempt&&e.payload.attempt.status!=='in_progress'){sync326(e.payload.attempt);render326()}}\n finally{busy=false;if(dirty&&!ending&&!conflict&&attempt?.status==='in_progress'){clearTimeout(saveTimer);saveTimer=setTimeout(save326,2500)}}\n}\nasync function waitSave326(){while(busy)await new Promise(r=>setTimeout(r,100))}\nasync function submit326(){\n if(ending||attempt?.status!=='in_progress')return;\n const unanswered=attempt.questions.filter(q=>q.type!=='feedback'&&!answered328(q)).length;\n if(!confirm((unanswered?unanswered+'問未回答です。':'')+'解答を提出しますか？'))return;\n ending=true;clearTimeout(saveTimer);const b=document.getElementById('weSubmit');if(b)b.disabled=true;\n try{await waitSave326();if(attempt.status!=='in_progress')return;const d=await api326('submit','POST',{answers:{...answers},revision});sync326(d.attempt);dirty=false;message326('');render326()}\n catch(e){message326(e.message,true);if(b)b.disabled=false}\n finally{ending=false}\n}\nasync function timeout326(){\n if(ending||attempt?.status!=='in_progress')return;\n ending=true;clearTimeout(saveTimer);const b=document.getElementById('weSubmit');if(b)b.disabled=true;\n ROOT.querySelectorAll('[data-id]').forEach(el=>el.disabled=true);\n try{await waitSave326();const d=await api326('attempt');setExamKind327(d.kind);sync326(d.attempt);dirty=false;render326();if(attempt.status!=='in_progress')message326('制限時間が終了しました。保存済みの回答を提出しました。')}\n catch(e){message326('時間終了後の提出確認に失敗しました。再読み込みしてください。',true)}\n finally{ending=false}\n}\nfunction tick326(){\n const el=document.getElementById('weClock');if(!el||!attempt)return;\n const ms=Math.max(0,Number(attempt.deadline_at)-Date.now()-clockOffset),sec=Math.ceil(ms/1000);\n el.textContent=String(Math.floor(sec/60)).padStart(2,'0')+':'+String(sec%60).padStart(2,'0');\n if(ms<=60000)el.style.color='#ffd1c8';\n if(ms<=0){clearInterval(timer);timeout326()}\n}\nasync function load326(){\n message326('');try{const d=await api326('attempt');setExamKind327(d.kind);sync326(d.attempt);dirty=false;render326()}catch(e){ROOT.innerHTML='<div class=\"wePanel\"><p class=\"weError\">'+escape326(e.message)+'</p><a href=\"/trainee\" class=\"btn small\">ポータルへ戻る</a></div>'}\n}\nwindow.addEventListener('beforeunload',e=>{if(attempt?.status==='in_progress'&&(dirty||busy)){e.preventDefault();e.returnValue=''}});\ndocument.addEventListener('visibilitychange',()=>{if(document.visibilityState==='hidden'&&attempt?.status==='in_progress'){if(dirty)save326();fetch('/api/trainee/written-exam/leave?reservation='+WID,{method:'POST',headers:{'content-type':'application/json'},body:'{}',keepalive:true}).catch(()=>{})}});\nsetExamKind327(examKind327);load326();\n";
const WRITTEN_EXAM_ADMIN_SCRIPT326="const WID=Number(new URLSearchParams(location.search).get('reservation')||0), ROOT=document.getElementById('weAdminRoot'), MSG=document.getElementById('weAdminMessage'), SETTINGS=document.getElementById('weSettings');\nlet examKind327=new URLSearchParams(location.search).get('kind')||'recruitment';if(!['recruitment','violation','academic'].includes(examKind327))examKind327='recruitment';\nconst examLabel327=()=>examKind327==='violation'?'違反テスト':examKind327==='academic'?'学科テスト':'本採用筆記試験';\nfunction setExamKind327(kind){if(['recruitment','violation','academic'].includes(kind))examKind327=kind;document.title=examLabel327()+' 管理';const h=document.querySelector('.weHeader h1');if(h)h.textContent=document.title;}\nconst examListUrl327=()=>'/admin/written-exam?kind='+examKind327;\nconst escape326=s=>String(s??'').replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\nconst api326=async(action,method='GET',data=null,reservation=WID)=>{\n const r=await fetch('/api/admin/written-exam/'+action+'?kind='+examKind327+(reservation?'&reservation='+reservation:''),{method,cache:'no-store',headers:{'content-type':'application/json'},...(data!==null?{body:JSON.stringify(data)}:{})});\n const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'通信に失敗しました');return d;\n};\nconst label326=s=>({not_authorized:'未許可',authorized:'受験許可済み',in_progress:'受験中',submitted:'提出済み・採点待ち',graded:'採点済み',reserved:'予約確定',completed:'受講済み',retake:'再受講',absent:'欠席',cancelled:'取消'}[s]||s||'未許可');\nconst fmt326=ms=>ms?new Date(Number(ms)).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo',hour12:false}):'—';\nconst msg326=(text='',error=false)=>{MSG.textContent=text;MSG.className=text?(error?'weError':'weSuccess'):''};\nlet settings=null,review=null,changed=false;\nasync function loadList326(){\n ROOT.innerHTML='<div class=\"wePanel\">読み込み中…</div>';\n try{\n  const d=await api326('list','GET',null,0);setExamKind327(d.kind);\n  ROOT.innerHTML='<div class=\"wePanel\"><div class=\"weQuestionHead\"><h2>'+examLabel327()+'・受験管理</h2><button class=\"btn small\" id=\"weListReload\">更新</button></div><p class=\"weMuted\">問題：'+(d.enabled?'公開中':'未公開')+' ／ 確定予約と受験記録（最大150件）</p>'+\n  (d.rows.length?d.rows.map(x=>'<div class=\"weListItem\"><div class=\"weRow\"><strong>'+escape326(x.player_name)+'</strong><span class=\"weTag\">'+escape326(label326(x.written_status))+'</span></div><div class=\"weMuted\">'+escape326(x.title)+' ／ '+escape326(x.assigned_instructor||'担当未設定')+' ／ '+escape326(label326(x.status))+'</div>'+\n   (x.score!==null&&x.score!==undefined?'<div><strong>'+escape326(x.score)+'点</strong>（基準 '+escape326(x.pass_score)+'点）</div>':'')+'<a class=\"btn small\" href=\"/admin/written-exam?reservation='+Number(x.id)+'&kind='+examKind327+'\" style=\"margin-top:7px\">詳細を確認</a></div>').join(''):'<p class=\"weMuted\">確定した'+examLabel327()+'の予約はありません。</p>')+'</div>';\n  document.getElementById('weListReload').onclick=loadList326;\n }catch(e){ROOT.innerHTML='<p class=\"weError\">'+escape326(e.message)+'</p>'}\n}\nasync function loadReview326(){\n try{review=await api326('attempt');setExamKind327(review.kind);renderReview326()}catch(e){ROOT.innerHTML='<div class=\"wePanel\"><p class=\"weError\">'+escape326(e.message)+'</p><a href=\"'+examListUrl327()+'\" class=\"btn small\">受験管理に戻る</a></div>'}\n}\nfunction renderReview326(){\n const x=review.reservation,a=review.attempt;\n let content='<div class=\"wePanel\"><div class=\"weQuestionHead\"><h2>'+escape326(x.player_name)+'｜'+escape326(x.title)+'</h2><span class=\"weTag\">'+escape326(label326(a.status))+'</span></div><p class=\"weMuted\">担当教官：'+escape326(x.assigned_instructor||'未設定')+'<br>予約状態：'+escape326(label326(x.status))+'</p>';\n if(a.status==='not_authorized'){\n  content+='<p class=\"weMuted\">問題：'+(review.published?'公開中（'+review.question_count+'問）':'未公開')+'</p><button class=\"btn primary weFull\" id=\"weAuthorize\" '+(review.published&&x.status==='reserved'?'':'disabled')+'>この研修生の受験を許可する</button><p class=\"weMuted\">受験許可時点の問題・配点・設定が固定されます。</p>';\n }else{\n  content+='<div class=\"weGrid\"><div><div class=\"weMuted\">問題数</div><strong>'+a.question_count+'問</strong></div><div><div class=\"weMuted\">制限時間・合格点</div><strong>'+a.minutes+'分／'+a.pass_score+'点</strong></div></div><p class=\"weMuted\">許可：'+escape326(fmt326(a.authorized_at))+' ／ '+escape326(a.authorized_by)+'<br>開始：'+escape326(fmt326(a.started_at))+'<br>提出：'+escape326(fmt326(a.submitted_at))+(a.submission_reason==='timeout'?'（時間終了）':'')+'<br>画面離脱記録：'+escape326(a.leave_count||0)+'回（最後：'+escape326(fmt326(a.last_left_at))+'）</p>';\n  if(a.status==='graded'){\n   content+='<div class=\"weScore\">'+escape326(a.score)+'点 / 100点</div><p class=\"'+(a.score>=a.pass_score?'weSuccess':'weError')+'\">筆記試験基準：'+(a.score>=a.pass_score?'到達':'未到達')+'</p><p class=\"weMuted\">採点：'+escape326(a.graded_by)+' ／ '+escape326(fmt326(a.graded_at))+'</p>';\n  }\n }\n content+='<div class=\"weRow\" style=\"margin-top:8px\"><button class=\"btn small\" id=\"weReviewReload\">更新</button><a class=\"btn small\" href=\"'+examListUrl327()+'\">受験一覧へ</a><a class=\"btn small\" href=\"/admin\">予約管理へ</a></div></div>';\n if(['submitted','graded'].includes(a.status)){\n  content+='<div class=\"wePanel\"><h2>答案・採点</h2>'+a.questions.map((q,i)=>{\n   let inner='<section class=\"weQuestion\"><div class=\"weQuestionHead\"><strong>第'+(i+1)+'問</strong><span class=\"weTag\">'+(q.type==='feedback'?'採点対象外':'配点 '+q.points)+'</span></div><div class=\"wePrompt\">'+escape326(q.text)+'</div>';\n   const answer=a.answers[q.id];\n   if(q.type==='choice'){\n    inner+='<p class=\"weMuted\">研修生の回答：<strong>'+escape326(Number.isInteger(answer)?q.choices[answer]:'未回答')+'</strong><br>正解：<strong>'+escape326(q.choices[q.correct])+'</strong></p><div class=\"'+(a.grades[q.id]===q.points?'weSuccess':'weError')+'\">'+escape326(a.grades[q.id]??0)+' / '+q.points+'点（自動採点）</div>';\n   }else if(q.type==='feedback'){\n    inner+='<p class=\"weMuted\">感想・採点対象外</p><div class=\"wePrompt\">'+escape326(answer||'未回答')+'</div>';\n   }else if(q.type==='multi'){\n    const selected=Array.isArray(answer)?answer:[];\n    inner+='<p class=\"weMuted\">研修生の回答：<strong>'+escape326(selected.length?selected.map(j=>q.choices[j]).join(' ／ '):'未回答')+'</strong></p>';\n    if(q.correct?.length)inner+='<p class=\"weMuted\">正解：'+escape326(q.correct.map(j=>q.choices[j]).join(' ／ '))+'</p><div class=\"'+(a.grades[q.id]===q.points?'weSuccess':'weError')+'\">'+escape326(a.grades[q.id]??0)+' / '+q.points+'点（自動採点）</div>';\n    else inner+='<p class=\"weMuted\">正解未設定・教官採点</p>'+(q.rubric?'<div class=\"wePrompt\">'+escape326(q.rubric)+'</div>':'')+(a.status==='submitted'?'<label class=\"weField\">得点（0〜'+q.points+'）<input type=\"number\" min=\"0\" max=\"'+q.points+'\" step=\"1\" inputmode=\"numeric\" data-grade=\"'+q.id+'\" placeholder=\"得点を入力\"></label>':'<p><strong>'+escape326(a.grades[q.id]??0)+' / '+q.points+'点</strong></p>');\n   }else{\n    inner+='<p class=\"weMuted\">研修生の回答</p><div class=\"wePrompt\">'+escape326(answer||'未回答')+'</div>'+(q.rubric?'<div class=\"weMuted\">採点基準・模範解答</div><div class=\"wePrompt\">'+escape326(q.rubric)+'</div>':'')+\n      (a.status==='submitted'?'<label class=\"weField\">得点（0〜'+q.points+'）<input type=\"number\" min=\"0\" max=\"'+q.points+'\" step=\"1\" inputmode=\"numeric\" data-grade=\"'+q.id+'\" placeholder=\"得点を入力\"></label>':'<p><strong>'+escape326(a.grades[q.id]??0)+' / '+q.points+'点</strong></p>');\n   }\n   return inner+'</section>';\n  }).join('')+(a.status==='submitted'?'<button id=\"weGrade\" class=\"btn primary weFull\">採点を確定する</button>':'<p class=\"weMuted\">採点済みの得点は予約管理の'+examLabel327()+'判定に反映されます。教官が最終的に合格・不合格を選択してください。</p><a class=\"btn primary weFull\" href=\"/admin\">試験の最終判定へ</a>')+'</div>';\n }\n ROOT.innerHTML=content;\n document.getElementById('weReviewReload').onclick=loadReview326;\n const auth=document.getElementById('weAuthorize');if(auth)auth.onclick=async()=>{if(!confirm('受験を許可しますか？ 問題と合格条件は、この時点の設定で固定されます。'))return;auth.disabled=true;try{await api326('authorize','POST',{});msg326('受験を許可しました。');await loadReview326()}catch(e){msg326(e.message,true);auth.disabled=false}};\n const grade=document.getElementById('weGrade');if(grade)grade.onclick=async()=>{\n  const values={};for(const el of ROOT.querySelectorAll('[data-grade]')){const v=Number(el.value);if(!el.value.trim()||!Number.isInteger(v)||v<0||v>Number(el.max)){msg326('すべての手動採点問題の得点を配点内で入力してください。',true);el.focus();return}values[el.dataset.grade]=v}\n  if(!confirm('採点を確定しますか？ 確定した得点は試験の最終判定に反映されます。'))return;\n  grade.disabled=true;try{await api326('grade','POST',{grades:values,revision:a.revision});msg326('採点を確定しました。');await loadReview326()}catch(e){msg326(e.message,true);grade.disabled=false}\n };\n}\nfunction blankQuestion326(type='choice'){return type==='feedback'?{type,text:'',points:0}:type==='essay'?{type,text:'',points:5,rubric:''}:type==='multi'?{type,text:'',points:5,choices:['',''],correct:[],rubric:''}:{type,text:'',points:5,choices:['',''],correct:0}}\nfunction renderSettings326(){\n if(!SETTINGS||!settings)return;\n const c=settings.config;\n SETTINGS.innerHTML='<details class=\"wePanel\" '+(WID?'':'open')+'><summary style=\"font-weight:800;color:#173d67;cursor:pointer\">'+examLabel327()+'：試験設定・問題登録（管理者専用）</summary><div style=\"margin-top:12px\"><div class=\"weGrid\"><label class=\"weField\">制限時間（分）<input id=\"weMinutes\" type=\"number\" min=\"1\" max=\"180\" value=\"'+c.minutes+'\"></label><label class=\"weField\">合格点（100点満点）<input id=\"wePass\" type=\"number\" min=\"1\" max=\"100\" value=\"'+c.pass_score+'\"></label></div><label class=\"weCheck\"><input type=\"checkbox\" id=\"weShuffleQ\" '+(c.shuffle_questions?'checked':'')+'>出題順をランダムにする</label><label class=\"weCheck\"><input type=\"checkbox\" id=\"weShuffleC\" '+(c.shuffle_choices?'checked':'')+'>選択肢の順番をランダムにする</label><label class=\"weCheck\"><input type=\"checkbox\" id=\"wePublished\" '+(c.enabled?'checked':'')+'>'+examLabel327()+'を公開・有効化する</label><p class=\"weMuted\">受験許可後の問題・制限時間・合格点は、変更の影響を受けません。配点合計に応じて100点満点へ換算します。</p><h2>問題登録 <span class=\"weTag\" id=\"weCount\">'+c.questions.length+'問</span></h2><div id=\"weQuestions\">'+c.questions.map((q,i)=>{\n  let inner='<section class=\"weQuestion\"><div class=\"weQuestionHead\"><strong>第'+(i+1)+'問</strong><button type=\"button\" class=\"btn small danger\" data-action=\"delete\" data-index=\"'+i+'\">削除</button></div><div class=\"weGrid\"><label class=\"weField\">出題形式<select data-index=\"'+i+'\" data-key=\"type\"><option value=\"choice\" '+(q.type==='choice'?'selected':'')+'>選択式</option><option value=\"essay\" '+(q.type==='essay'?'selected':'')+'>記述式</option><option value=\"multi\" '+(q.type==='multi'?'selected':'')+'>複数選択式</option><option value=\"feedback\" '+(q.type==='feedback'?'selected':'')+'>感想（採点対象外）</option></select></label><label class=\"weField\">配点<input type=\"number\" min=\"'+(q.type==='feedback'?0:1)+'\" max=\"100\" data-index=\"'+i+'\" data-key=\"points\" value=\"'+q.points+'\" '+(q.type==='feedback'?'disabled':'')+'></label></div><label class=\"weField\">問題文<textarea rows=\"3\" maxlength=\"1200\" data-index=\"'+i+'\" data-key=\"text\">'+escape326(q.text)+'</textarea></label>';\n  if(q.type==='choice'||q.type==='multi'){\n   inner+=q.choices.map((v,j)=>'<div class=\"weRow\" style=\"align-items:flex-end\"><label class=\"weField\" style=\"flex:1;min-width:0\">選択肢 '+(j+1)+'<input maxlength=\"400\" data-index=\"'+i+'\" data-choice=\"'+j+'\" value=\"'+escape326(v)+'\"></label>'+(q.choices.length>2?'<button class=\"btn small danger\" type=\"button\" data-action=\"removeChoice\" data-index=\"'+i+'\" data-choice=\"'+j+'\" style=\"margin-bottom:10px\">削除</button>':'')+'</div>').join('');\n   if(q.choices.length<(q.type==='multi'?12:6))inner+='<button class=\"btn small\" type=\"button\" data-action=\"addChoice\" data-index=\"'+i+'\">＋ 選択肢を追加</button>';\n   if(q.type==='multi')inner+='<div class=\"weMuted\">正解（複数選択可・未選択なら教官が手動採点）</div>'+q.choices.map((_,j)=>'<label class=\"weCheck\"><input type=\"checkbox\" data-multi-index=\"'+i+'\" data-correct-choice=\"'+j+'\" '+((q.correct||[]).includes(j)?'checked':'')+'>選択肢 '+(j+1)+'</label>').join('')+'<label class=\"weField\">採点基準・模範解答（教官のみ）<textarea rows=\"4\" maxlength=\"1600\" data-index=\"'+i+'\" data-key=\"rubric\">'+escape326(q.rubric||'')+'</textarea></label>';\n   else inner+='<label class=\"weField\">正解<select data-index=\"'+i+'\" data-key=\"correct\">'+q.choices.map((_,j)=>'<option value=\"'+j+'\" '+(j===q.correct?'selected':'')+'>選択肢 '+(j+1)+'</option>').join('')+'</select></label>';\n  }else if(q.type==='essay')inner+='<label class=\"weField\">採点基準・模範解答（教官のみ）<textarea rows=\"4\" maxlength=\"1600\" data-index=\"'+i+'\" data-key=\"rubric\">'+escape326(q.rubric||'')+'</textarea></label>';\n  return inner+'</section>';\n }).join('')+'</div><div class=\"weRow\"><button class=\"btn small\" type=\"button\" id=\"weAddChoice\">＋ 選択式を追加</button><button class=\"btn small\" type=\"button\" id=\"weAddEssay\">＋ 記述式を追加</button><button class=\"btn small\" type=\"button\" id=\"weAddMulti\">＋ 複数選択式を追加</button><button class=\"btn small\" type=\"button\" id=\"weAddFeedback\">＋ 感想欄を追加</button></div><button id=\"weSaveSettings\" class=\"btn primary weFull\" style=\"margin-top:12px\">試験設定・問題を保存</button><p id=\"weSettingsStatus\" class=\"weMuted\">'+(changed?'未保存の変更があります。':settings.updated_at?'最終更新：'+escape326(fmt326(settings.updated_at))+' ／ '+escape326(settings.updated_by):c.questions.length?'問題を登録済みです（公開設定を確認してください）。':'まだ問題は登録されていません。')+'</p></div></details>';\n const mark=()=>{changed=true;const e=document.getElementById('weSettingsStatus');if(e)e.textContent='未保存の変更があります。'};\n document.getElementById('weMinutes').oninput=e=>{c.minutes=Number(e.target.value);mark()};\n document.getElementById('wePass').oninput=e=>{c.pass_score=Number(e.target.value);mark()};\n document.getElementById('weShuffleQ').onchange=e=>{c.shuffle_questions=e.target.checked;mark()};\n document.getElementById('weShuffleC').onchange=e=>{c.shuffle_choices=e.target.checked;mark()};\n document.getElementById('wePublished').onchange=e=>{c.enabled=e.target.checked;mark()};\n SETTINGS.querySelectorAll('[data-index][data-key], [data-index][data-choice]:not(button)').forEach(el=>{\n  const q=c.questions[Number(el.dataset.index)];\n  el.addEventListener(el.tagName==='SELECT'?'change':'input',()=>{\n   if(el.dataset.choice!==undefined)q.choices[Number(el.dataset.choice)]=el.value;\n   else if(el.dataset.key==='type'){const t=el.value;const next=blankQuestion326(t);next.text=q.text;next.points=t==='feedback'?0:Math.max(1,q.points||5);c.questions[Number(el.dataset.index)]=next;mark();renderSettings326();return}\n   else q[el.dataset.key]=['correct','points'].includes(el.dataset.key)?Number(el.value):el.value;\n   mark();\n  });\n });\n SETTINGS.querySelectorAll('[data-multi-index]').forEach(el=>el.onchange=()=>{const q=c.questions[Number(el.dataset.multiIndex)],j=Number(el.dataset.correctChoice);q.correct=el.checked?[...new Set([...(q.correct||[]),j])]:q.correct.filter(x=>x!==j);mark();});\n SETTINGS.querySelectorAll('button[data-action]').forEach(el=>el.onclick=()=>{\n  const i=Number(el.dataset.index),q=c.questions[i];\n  if(el.dataset.action==='delete'){if(!confirm('この問題を削除しますか？'))return;c.questions.splice(i,1)}\n  else if(el.dataset.action==='addChoice'&&q.choices.length<(q.type==='multi'?12:6))q.choices.push('');\n  else if(el.dataset.action==='removeChoice'&&q.choices.length>2){const j=Number(el.dataset.choice);q.choices.splice(j,1);q.correct=q.type==='multi'?q.correct.filter(k=>k!==j).map(k=>k>j?k-1:k):q.correct===j?0:q.correct>j?q.correct-1:q.correct;}\n  mark();renderSettings326();\n });\n const append=type=>{if(c.questions.length>=60){msg326('問題は最大60問です。',true);return}c.questions.push(blankQuestion326(type));mark();renderSettings326();SETTINGS.querySelector('#weQuestions section:last-child')?.scrollIntoView({block:'center',behavior:'smooth'})};\n document.getElementById('weAddChoice').onclick=()=>append('choice');\n document.getElementById('weAddEssay').onclick=()=>append('essay');\n document.getElementById('weAddMulti').onclick=()=>append('multi');\n document.getElementById('weAddFeedback').onclick=()=>append('feedback');\n document.getElementById('weSaveSettings').onclick=async()=>{\n  const b=document.getElementById('weSaveSettings');if(c.enabled&&!confirm('試験設定を保存し、問題を公開しますか？'))return;\n  b.disabled=true;try{settings=await api326('settings','PUT',{revision:settings.revision,config:c},0);changed=false;msg326('試験設定を保存しました。');renderSettings326();if(!WID)loadList326();else loadReview326()}catch(e){msg326(e.message,true);b.disabled=false}\n };\n}\nasync function loadSettings326(){\n if(!SETTINGS)return;\n try{settings=await api326('settings','GET',null,0);renderSettings326()}catch(e){SETTINGS.innerHTML='<p class=\"weError\">'+escape326(e.message)+'</p>'}\n}\nwindow.addEventListener('beforeunload',e=>{if(changed){e.preventDefault();e.returnValue=''}});\nsetExamKind327(examKind327);loadSettings326();if(WID>0)loadReview326();else loadList326();\n";
function writtenExamAdminBody326(owner){return "<style>.we326{max-width:760px;margin:auto;padding:12px 12px 36px}\n.we326 .weHeader{background:#102b46;color:#fff;padding:18px;border-radius:12px;margin:0 0 12px}\n.we326 .weHeader .weKicker{font-size:12px;color:#d4e3f3;font-weight:800}\n.we326 .weHeader h1{font-size:24px;margin:7px 0;color:#fff;line-height:1.35}\n.we326 .weHeader a{color:#fff;text-decoration:none;font-weight:800;font-size:13px}\n.we326 .wePanel{background:#fff;border:1px solid #cedbe8;padding:16px;border-radius:12px;margin:11px 0;color:#142c46}\n.we326 h2{font-size:19px;margin:0 0 12px;color:#173d67}\n.we326 h3{font-size:15px;margin:0 0 8px;color:#173d67}\n.we326 .weMuted{color:#526579;font-size:13px;line-height:1.6}\n.we326 .weError{background:#fff2f0;color:#a72d22;border:1px solid #f1c2bc;padding:10px;border-radius:8px;white-space:pre-wrap}\n.we326 .weSuccess{background:#edf7ee;color:#176e38;border:1px solid #bfe1c6;padding:10px;border-radius:8px}\n.we326 .weRow{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n.we326 .weGrid{display:grid;grid-template-columns:1fr 1fr;gap:10px}\n.we326 .weField{display:block;margin:10px 0;font-size:13px;font-weight:800;color:#354d66}\n.we326 .weField input,.we326 .weField textarea,.we326 .weField select{display:block;width:100%;margin-top:5px;padding:10px;border:1px solid #c9d7e5;border-radius:8px;background:#fff;color:#132e4c;font-size:16px;min-height:42px;box-sizing:border-box}\n.we326 .weField textarea{resize:vertical;min-height:85px;white-space:pre-wrap}\n.we326 .weCheck{display:flex;align-items:center;gap:8px;font-size:14px;cursor:pointer;margin:6px 0}\n.we326 .weCheck input,.we326 .weOption input{width:20px!important;height:20px!important;min-height:0!important;flex:none;margin:0;accent-color:#164f92}\n.we326 .weQuestion{padding:14px;border:1px solid #d6e2ec;border-radius:10px;margin:11px 0;background:#f8fbff;overflow-wrap:anywhere;min-width:0}\n.we326 .weOption{display:flex;gap:9px;align-items:flex-start;border:1px solid #d2deea;background:#fff;border-radius:9px;margin:7px 0;padding:11px;font-size:15px;line-height:1.55;color:#16344f;cursor:pointer;white-space:pre-wrap;overflow-wrap:anywhere}\n.we326 .weOption:has(input:checked){border-color:#164f92;background:#eaf3ff}\n.we326 .wePrompt{white-space:pre-wrap;font-size:16px;line-height:1.6;margin:10px 0;color:#142c46}\n.we326 .weTimer{position:sticky;top:0;z-index:10;background:#102b46;color:#fff;border-radius:10px;padding:12px 14px;display:flex;align-items:center;justify-content:space-between;box-shadow:0 4px 12px #142c4622;gap:10px;flex-wrap:wrap}\n.we326 .weClock{font-size:22px;font-weight:900;font-variant-numeric:tabular-nums}\n.we326 .weScore{font-size:32px;font-weight:900;color:#173d67;font-variant-numeric:tabular-nums}\n.we326 .weQuestionHead{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}\n.we326 .weTag{font-size:11px;border-radius:15px;background:#e8f0f9;color:#173d67;padding:4px 8px;font-weight:800}\n.we326 .weFull{width:100%;display:block;text-align:center}\n.we326 .weListItem{border:1px solid #d6e2ec;border-radius:9px;padding:12px;margin:7px 0}\n.we326 .weListItem strong{overflow-wrap:anywhere}\n.we326 [hidden]{display:none!important}\n@media(max-width:480px){.we326{padding:8px 8px 24px}.we326 .wePanel{padding:12px}.we326 .weQuestion{padding:11px}.we326 .weHeader h1{font-size:21px}.we326 .weGrid{grid-template-columns:1fr 1fr}}\n</style><main class=\"we326\"><div class=\"weHeader\"><div class=\"weKicker\">LOMITA POLICE</div><h1>本採用筆記試験 管理</h1><a href=\"/admin\">← 戻る</a></div><div id=\"weAdminMessage\" aria-live=\"polite\"></div>"+(owner?'<div id="weSettings"><div class="wePanel">設定を読み込み中…</div></div>':'')+"<div id=\"weAdminRoot\"><div class=\"wePanel\">読み込み中…</div></div></main>";}


// Instructor-only course manuals.
const COURSE_MANUALS_325 = [{number:1,title:'学科1｜警察の心得、青チャット',html:"<div class=\"courseManualContent325\">\n  <section><h4>画録について</h4><ul><li>画録時のマイクのオン・オフの切り替え方法を説明する。</li><li>画録は3日以上保存する。問題が発生した場合は7日ほど保存するとよい。</li></ul></section>\n  <section><h4>立ち振る舞い</h4><ul><li>警察官としてふさわしい発言・態度を心がける。</li><li>ギャングとの関係性に注意し、癒着や情報漏洩を行わない。</li></ul></section>\n  <section><h4>青チャット</h4><ul><li><code>/flobby</code> と機関から青チャットができる。</li></ul></section>\n  <section><h4>地下で出す警察車両について</h4><ul><li>どの車両がジョブ車に該当するかを説明する。</li><li>使用する場面：市内巡回、指名手配ジョブ、要請があった際など。</li><li>車両は10分で消える。歩行者ゾーンでは消えないため、ゲーム内で海に廃棄する。</li></ul><div class=\"courseManualImportant325\"><strong>私用車で外に出る場合、警察業務は一切できません。</strong><p>「俺、違反あるで？」などと言われても、自首を促してください。</p></div></section>\n  <section><h4>追跡装置とはいつ使う？</h4><ul><li>使用する状況と、使用してはいけない状況を説明する。</li></ul></section>\n</div>"},{number:2,title:"学科2｜荒らしと違反者の違い",html:"<div class=\"courseManualContent325\">\n  <section><h4>荒らしとは</h4><ul><li>プロジェクトルールに反する行為を、<strong>常習的かつ継続的に行う人。</strong></li></ul></section>\n  <section><h4>違反者とは</h4><ul><li>プロジェクトルールの範疇でゲーム内違反を犯す人。</li><li>プロジェクトルールに反していても、警察官の警告で行為をやめる場合は、<strong>違反者と捉えてよい。</strong></li></ul></section>\n  <section><h4>マクロの登録</h4><ul><li>マクロを1つずつ提示し、研修生に登録させてください。</li></ul></section>\n</div>"},{number:3,title:"学科3｜基本操作の手順",html:"<div class=\"courseManualContent325\">\n  <section><h4>刑務所の管理</h4><p>牢屋に投獄する際に使用する。</p><ol><li>プレイヤー欄に表示された名前をタップする。</li><li>一番下までスクロールして、<strong>「すべての違反」の各ページをスクショ</strong>する。</li><li>ページを閉じ、一番上の投獄ボタンを押して投獄する。</li><li><strong>投獄ログのスクショ</strong>も必要であることを伝える。</li></ol></section>\n  <section><h4>違反の記録</h4><ol><li>表示されたプレイヤー名を選択する。</li><li><strong>「付与する違反」</strong>を選択する。</li><li>上の欄に該当違反の略称（3.1、3.2など）を記入する。</li><li>下の欄に違反の名称を記入する。</li></ol></section>\n  <section><h4>手錠</h4><ul><li>研修生に実践させてください。</li></ul></section>\n  <section><h4>追跡装置</h4><ul><li>学科1で説明した使用条件を復習し、使い方を説明する。</li><li>4つのポケットに入れて、相手にスライドしても付けられることを伝える。</li><li>警察訓練生の場合は一覧に名前が出ないため、スライドして付ける方法を教える。</li><li>付けられる距離は<strong>48〜49m</strong>まで。</li></ul></section>\n  <section><h4>書類の提示を要求</h4><p>使用する状況を説明する。</p><ol><li>職務質問</li><li>銃器の所持を確認した際</li><li>手錠をして、スクショを撮る際（※）</li></ol><h4 style=\"margin-top:12px\">追跡が自動で付くタイミング</h4><ul><li>書類の提示を拒否した場合。</li><li>提示してもらった際、相手に違反がある場合。</li><li>書類の提示を要求したが、相手が離れた場合（<strong>3.6の違反は付かない</strong>）。</li></ul><p>※ 書類を見られなかった場合は、ゲーム内で手錠をすると強制的に見られることを伝える。</p></section>\n  <section><h4>最後に：必要なスクショのおさらい</h4><div class=\"courseManualImportant325\"><strong>必要なスクショは以下の3種類。</strong><ul><li>IDカードのスクショ</li><li>すべての違反のスクショ</li><li>投獄ログのスクショ</li></ul></div></section>\n</div>"},{number:4,title:"学科4｜軽犯罪について",html:"<div class=\"courseManualContent325\">\n  <section><div class=\"courseManualImportant325\"><strong>軽犯罪：1つの違反につき5分</strong><p>3.4.1 スピード違反は罰金であり、検挙の対象外。</p></div></section>\n  <section><h4>3.1 逮捕の抵抗</h4><p>指示に従わない人の<strong class=\"courseManualEmphasis325\">現行犯</strong>。</p><h4 style=\"margin-top:12px\">3.2 合法的命令の不服従</h4><p>指示に従わない人の<strong class=\"courseManualEmphasis325\">現行犯</strong>。</p><div class=\"courseManualImportant325\"><strong>3.1・3.2共通：指示に従った場合は自首を促す。ごねた場合は違反を付与する。</strong></div></section>\n  <section><h4>3.3 逮捕抵抗行為の幇助</h4><ul><li>違反者を逮捕しようとした際、逃走の手助けをした人に付与する違反。</li><li>アドレナリン、蘇生（医師団）を行っている人には、ゲーム内でテーザーを使用して止め、蘇生しないよう伝える。</li><li>それでも蘇生した場合は逮捕する。</li></ul></section>\n  <section><h4>3.4 交通ルール違反</h4><p>逆走、電柱を倒す行為に付与する違反。</p></section>\n  <section><h4>3.4.1 スピード違反</h4><ul><li>スピードカメラドローンによって自動記録される。</li><li>処罰は<strong>罰金</strong>。</li><li><strong>検挙の対象外</strong>であることを伝える。</li></ul></section>\n  <section><h4>3.5 民間人への暴行</h4><ul><li>市民同士の殴り合い、または一方的な暴行に対し、武力を行使している側に付与する違反。</li><li><strong class=\"courseManualEmphasis325\">機関を殴っている場合は1.12が付く。</strong></li></ul></section>\n  <section><h4>3.6 書類の提示拒否</h4><ul><li>カード類の提出を拒否した人に付与する違反。</li><li>武器の所持を確認し、銃器携帯許可証の不所持が発覚した場合は3.6を使用する。</li><li>抵抗した場合は現行犯とし、3.1と3.2を一緒に付与する。</li></ul><div class=\"courseManualImportant325\"><strong>3.6の自動付与について</strong><ul><li>提示を拒否した場合は自動で3.6が付与される。</li><li>ただし、<strong>走って逃走した場合は自動付与されないため、書類の提示拒否として3.6を手動で付与する。</strong></li></ul></div></section>\n</div>"},{number:5,title:"学科5｜社会違反について",html:"<div class=\"courseManualContent325\">\n  <section><div class=\"courseManualImportant325\"><strong>社会違反：1個の違反につき10分</strong></div></section>\n  <section><h4>2.1 政府所有物への損壊</h4><ul><li>救急車、パトカーなどの機関車両にダメージを与える行為。</li><li>ゲーム内で銃で撃つ、パトカーに車両をぶつける行為も含まれることを伝える。</li></ul><div class=\"courseManualImportant325\"><strong>スピードカメラドローンへの攻撃は自動付与されるため、自分で違反を付与しないように教える。</strong></div></section>\n  <section><h4>2.2 私有財産の損壊</h4><ul><li>私用車が傷つけられた際に付与する違反。</li><li>2.1と同様、ゲーム内で銃で撃つ、車両をぶつける行為なども含まれることを伝える。</li></ul></section>\n  <section><h4>2.3 警察または救急車に対する虚偽の緊急呼び出し</h4><ul><li>ダウン通知などで現場へ向かったが、現場に何もなかった場合に付与する違反。</li><li><strong>警察官への虚偽発言</strong>でも付与できることを伝える。</li><li>無理に付与せず、状況を確認して判断する。</li></ul></section>\n  <section><h4>2.4 公序良俗に反する行為</h4><p><strong>VC乱用、公共の場での不適切な行動・発言</strong>をしている人に付与する違反。</p></section>\n  <section><h4>2.5 殺害脅迫</h4><p>ゲーム内で殺害または脅迫行為をしている人に付与する違反。</p></section>\n  <section><h4>2.6 職務中の州職員に対する侮辱</h4><ul><li>警察、医療または軍が侮辱された際に付与する違反。</li></ul><div class=\"courseManualImportant325\"><strong>1単語につき1つの違反が付く。</strong><p>例：「バカ！」「あほ！」の場合は2つ付く。</p><p><strong>暴言と侮辱を間違わずに処罰すること</strong>をしっかり伝える。</p></div></section>\n  <section><h4>2.7 恐喝・ゆすり</h4><p>「金よこせよ」などの恐喝・ゆすり行為に対して付与してよい。</p></section>\n</div>"},{number:6,title:"学科6｜重犯罪について",html:"<div class=\"courseManualContent325\">\n  <section><div class=\"courseManualImportant325\"><strong>重犯罪：1個の違反につき20分</strong></div></section>\n  <section><h4>1.1 州施設の占領</h4><p>軍凸に付与する違反。上官からの指示に従って付与すること。</p></section>\n  <section><h4>1.2 武力による州政府転覆</h4><p>アドミン対応が多い。軍凸者に付与する場合がある。</p></section>\n  <section><h4>1.3 誘拐及び人質の拘束</h4><p>ゲーム内で誘拐した人に付与する違反。</p></section>\n  <section><h4>1.4 過失運転致死</h4><p>轢かれた人がダウン（死亡）した際に付与する違反。</p></section>\n  <section><h4>1.5 私有財産の窃盗及び窃盗未遂</h4><p>他のプレイヤーの車を奪って逃走した際に付与する違反。</p><div class=\"courseManualImportant325\"><strong>⚠️ 車両強盗のイベント、ギャングジョブの場合は自動付与される。</strong><p>付与されていない場合もあるため、<strong>IDカードを確認</strong>し、1.5の違反が付いているか確認すること。</p></div></section>\n  <section><h4>1.5.1 銀行強盗または銀行強盗未遂</h4><ul><li>ATMハックのイベントで使用する。基本は自動付与。</li><li>未遂の場合は付いていないことがある。</li></ul><div class=\"courseManualImportant325\"><strong>1.5.1がすでに付与されているか必ず確認し、付いていない場合に付与すること。</strong></div></section>\n  <section><h4>1.6 職務中の州職員に対する窃盗</h4><p>パトカーなどを奪った研修生に付与する。基本は<strong>警察機関訓練生</strong>にのみ付与する。</p></section>\n  <section><h4>1.7 制限区域への不法侵入</h4><ul><li>グリーンゾーン内での違反者に付与する。</li><li>グリーンゾーン内の違反は<strong>1.7・3.1・3.2</strong>。</li><li>3.1と3.2の次に多い違反であることを伝える。</li></ul></section>\n  <section><h4>1.8 車両と歩行者の衝突事故</h4><ul><li>故意にVDMをしている人に付与する。</li><li><strong>警告を出した後も続ける場合</strong>も付与する。</li></ul></section>\n  <section><h4>1.9 公共の場での発砲</h4><p>警告を出した後も発砲を続ける人に付与する違反。</p><div class=\"courseManualImportant325\"><strong>ゲーム内で撃たれてマクロを出す暇がない場合は、相手を倒してから付与する。</strong></div></section>\n  <section><h4>1.10 職務中の州職員に対する贈賄または贈賄未遂</h4><ul><li>警察官に対して送金した人に付与する。送金した時点で付与してよい。</li><li>「送るね」と発言した人にも付与してよい。</li><li>送金された場合は、その場で返金する。</li><li>返金できなかった場合は金額をスクショして上官に報告する。</li></ul><div class=\"courseManualImportant325\"><strong>仲が良い人であっても、必ず一度断りを入れることを伝える。</strong></div></section>\n  <section><h4>1.11 殺人</h4><p><strong>自動付与。</strong>教官・警察官が自身で付与することはない。</p></section>\n  <section><h4>1.12 職務中の州職員に対する暴行</h4><ul><li>一般の人が州職員を殴るなどの行為をしている場合に付与する。</li><li>医療・軍は殴られても違反が自動付与されないため、手動で付与する。</li></ul><div class=\"courseManualImportant325\"><strong>手動付与が必要な場合</strong><ul><li>レッドゾーンでは警察官に対しても違反が自動付与されないため、自分で付与する。</li><li>警察官がグリーンゾーンにいて、相手がニュートラルゾーンから撃ってきた場合も自動付与されないため、自分で付与する。</li></ul></div></section>\n  <section><h4>最後に：ゾーンの違い</h4><ul><li><strong>グリーンゾーン：</strong>保護エリア。すべてのプレイヤーが安全を保てる場所。</li><li><strong>ニュートラルゾーン：</strong>公共の場。犯罪は可能だが、違反が付与されるエリア。</li><li><strong>レッドゾーン：</strong>犯罪可能エリア。違反をしても自動付与されないエリア。</li></ul><div class=\"courseManualImportant325\"><strong>職務中の州職員に対する違反は、レッドゾーンでも付与できることを伝える。</strong></div></section>\n  <section><h4>自動付与される違反</h4><ul><li><strong>3.4.1</strong> スピード違反</li><li><strong>3.6</strong> 書類提示拒否 <strong class=\"courseManualEmphasis325\">⚠️</strong></li><li><strong>2.1</strong> スピードカメラドローンに対する攻撃 <strong class=\"courseManualEmphasis325\">⚠️</strong></li><li><strong>1.5</strong> 私有財産の窃盗及び窃盗未遂 <strong class=\"courseManualEmphasis325\">⚠️</strong></li><li><strong>1.5.1</strong> 銀行強盗 <strong class=\"courseManualEmphasis325\">⚠️</strong></li><li><strong>1.11</strong> 殺人</li><li><strong>1.12</strong> 州職員（警察に対する場合）への暴行 <strong class=\"courseManualEmphasis325\">⚠️</strong></li></ul><div class=\"courseManualImportant325\"><strong>⚠️は警察官自身で付与する場合もある。</strong><p>手動付与が必要な条件は、各違反の説明を確認すること。</p></div></section>\n</div>"}];
function courseManualMarkup325(manual,instructor=false){
  return '<details class="courseManual325"><summary><span><strong>'+manual.title+'</strong><small>'+(instructor?'受理・研修時の指導内容を確認':'学科マニュアルを読む')+'</small></span><span class="courseManualChevron325" aria-hidden="true">›</span></summary>'+(instructor?'<div class="courseManualInstructor325">各項目を説明し、研修生の理解を確認してください。</div>':'')+manual.html+'</details>';
}
function courseManualForTitle325(title,manuals){
  const key=String(title||'').normalize('NFKC').replace(/\s+/g,'');
  const found=key.match(/^学科(?:第)?(\d+)(?!\d)/u);
  return found?manuals.find(m=>m.number===Number(found[1]))||null:null;
}
const COURSE_MANUAL_CLIENT_325 = 'const courseManuals325='+JSON.stringify(COURSE_MANUALS_325)+';\n'+courseManualMarkup325.toString()+'\n'+courseManualForTitle325.toString()+'\n';


const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: {"content-type":"application/json; charset=utf-8","cache-control":"no-store"}
});


const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");

async function adminSessionSignature(secret, expires, role = "owner") {
  const data = new TextEncoder().encode("lomita-admin:" + expires + ":" + role + ":" + secret);
  return b64url(await crypto.subtle.digest("SHA-256", data));
}

async function legacyAdminSessionSignature(secret, expires) {
  const data = new TextEncoder().encode("lomita-admin:" + expires + ":" + secret);
  return b64url(await crypto.subtle.digest("SHA-256", data));
}

async function getAdminSessionRole(request, secret) {
  const cookie = request.headers.get("cookie") || "";
  const match = cookie.match(/(?:^|;\s*)lomita_admin=([^;]+)/);
  if (!match) return null;
  const parts = decodeURIComponent(match[1]).split(".");

  // Current format: expires.role.signature
  if (parts.length === 3) {
    const [expiresRaw, roleRaw, sig] = parts;
    const expires = Number(expiresRaw);
    const role = roleRaw === "owner" ? "owner" : roleRaw === "manager" ? "manager" : "";
    if (!expires || expires < Date.now() || !role || !sig) return null;
    const expected = await adminSessionSignature(secret, expiresRaw, role);
    return sig === expected ? role : null;
  }

  // Compatibility with sessions issued before role separation.
  if (parts.length === 2) {
    const [expiresRaw, sig] = parts;
    const expires = Number(expiresRaw);
    if (!expires || expires < Date.now() || !sig) return null;
    const expected = await legacyAdminSessionSignature(secret, expiresRaw);
    return sig === expected ? "owner" : null;
  }
  return null;
}

async function verifyAdminSession(request, secret) {
  return Boolean(await getAdminSessionRole(request, secret));
}


// Individual admin accounts: revocable, database-backed sessions.
async function ensureAdminAccounts(env){
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, display_name TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'manager', salt TEXT NOT NULL, password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP)`).run();
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_login_sessions (token_hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)`).run();
}
async function ensureDiscordAdmins(env){
 await ensureAdminAccounts(env);
 const cols=(await env.DB.prepare('PRAGMA table_info(admin_accounts)').all()).results||[];
 if(!cols.some(c=>c.name==='discord_user_id'))await env.DB.prepare('ALTER TABLE admin_accounts ADD COLUMN discord_user_id TEXT').run();
 await env.DB.prepare('CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_discord_user ON admin_accounts(discord_user_id)').run();
 await env.DB.prepare('CREATE TABLE IF NOT EXISTS discord_owner_claims(token_hash TEXT PRIMARY KEY,account_id INTEGER NOT NULL,expires_at INTEGER NOT NULL)').run();
}

// 教官専用Discord OAuth: 管理者権限とは完全に分離する。
async function ensureInstructorDiscord(env){
 await ensureInstructors(env);
 const cols=(await env.DB.prepare('PRAGMA table_info(instructors)').all()).results||[];
 if(!cols.some(x=>x.name==='discord_user_id'))await env.DB.prepare('ALTER TABLE instructors ADD COLUMN discord_user_id TEXT').run();
 // Preserve existing instructor rows; blank IDs are not linked accounts.
 await env.DB.prepare("UPDATE instructors SET discord_user_id=NULL WHERE discord_user_id IS NOT NULL AND TRIM(discord_user_id)=''").run();
 try { await env.DB.prepare("CREATE UNIQUE INDEX IF NOT EXISTS idx_instructor_discord ON instructors(discord_user_id)").run(); } catch(e) { if(!/UNIQUE constraint failed/i.test(String(e.message)))throw e; }
 // Legacy duplicate IDs are blocked from authentication, never assigned arbitrarily.
 await env.DB.prepare('CREATE TABLE IF NOT EXISTS instructor_sessions(token_hash TEXT PRIMARY KEY,instructor_id INTEGER NOT NULL,expires_at INTEGER NOT NULL)').run();
}
async function teacherRegistrationSchema(env){await ensureDiscordAdmins(env);await ensureInstructorDiscord(env);await env.DB.prepare('CREATE TABLE IF NOT EXISTS teacher_registration_tokens(token_hash TEXT PRIMARY KEY,discord_id TEXT NOT NULL,expires_at INTEGER NOT NULL)').run();await env.DB.prepare('CREATE TABLE IF NOT EXISTS teacher_registration_requests(discord_id TEXT PRIMARY KEY,name TEXT NOT NULL)').run();await env.DB.prepare('CREATE TABLE IF NOT EXISTS teacher_name_history(instructor_id INTEGER,old_name TEXT,new_name TEXT,changed_at TEXT DEFAULT CURRENT_TIMESTAMP)').run();}
async function teacherRegistrationStart(env,profile,clearCookie){
 await teacherRegistrationSchema(env);
 const discordId=String(profile.id||'');if(!/^\d{15,25}$/.test(discordId))return json({error:'Discord ID不正'},400);
 const name=String(profile.global_name||profile.username||'Discordユーザー').replace(/[\x00-\x1f]/g,'').trim().slice(0,80)||'Discordユーザー';
 await env.DB.batch([
  env.DB.prepare("INSERT OR IGNORE INTO admin_accounts(username,display_name,role,salt,password_hash,active,discord_user_id) VALUES(?,?,'manager','discord-only','disabled',0,?)").bind('discord_'+discordId,name,discordId),
  env.DB.prepare("INSERT OR IGNORE INTO teacher_registration_requests(discord_id,name) SELECT discord_user_id,display_name FROM admin_accounts WHERE discord_user_id=? AND role<>'owner' AND NOT EXISTS(SELECT 1 FROM instructors WHERE discord_user_id=?)").bind(discordId,discordId)
 ]);
 return redirectAdmin('/admin?discord_pending=1',{'set-cookie':clearCookie});
}
function teacherForm(reg,ownerRegister=false){return new Response(`<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>body{font:16px system-ui;background:#edf1f6;padding:20px;color:#102b46}input,button{box-sizing:border-box;width:100%;padding:12px;margin:8px 0;font:inherit}button{background:#102b46;color:white;border:0;border-radius:8px}</style><h2>${ownerRegister?'管理者の教官兼任登録':reg?'教官登録申請':'教官名の変更'}</h2><form><label>ゲーム内の教官名<input id="name" required maxlength="80"></label><button>${reg?'登録申請を送信':'保存'}</button></form><p id="msg" role="status"></p><a href="/admin">管理画面へ</a><script>document.querySelector('form').onsubmit=async e=>{e.preventDefault();try{const name=document.getElementById('name').value;const send=relink=>fetch(location.pathname,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({name,relink})});let r=await send(false),d=await r.json();if(d.relink_required&&${ownerRegister}&&confirm(d.error)){r=await send(true);d=await r.json();}document.getElementById('msg').textContent=r.ok?(d.instructor?'教官登録確認済み：'+d.instructor.name:'${ownerRegister?'教官登録が完了しました':reg?'承認申請を受け付けました':'名前を変更しました'}'):(d.error||'失敗しました');if(r.ok&&${reg})document.querySelector('form').hidden=true;}catch(e){document.getElementById('msg').textContent='通信に失敗しました。再度お試しください。';}};</script></html>`,{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store'}})}
function instructorCookie(token,age){return `lomita_instructor=${token}; Max-Age=${age}; Path=/; HttpOnly; Secure; SameSite=Lax`}
async function instructorSession(request,env){
 await ensureInstructorDiscord(env);
 const m=(request.headers.get('cookie')||'').match(/(?:^|;\s*)lomita_instructor=([a-f0-9]{64})/);
 if(!m)return null;
 return await env.DB.prepare('SELECT i.id,i.name,i.instructor_rank,i.discord_user_id FROM instructor_sessions s JOIN instructors i ON i.id=s.instructor_id WHERE s.token_hash=? AND s.expires_at>? AND i.discord_user_id IS NOT NULL AND length(trim(i.discord_user_id))>0 AND (SELECT COUNT(*) FROM instructors x WHERE x.discord_user_id=i.discord_user_id)=1').bind(await adminDigest(m[1]),Date.now()).first();
}
function instructorPage(){return `<!doctype html><html lang="ja"><meta name="viewport" content="width=device-width,initial-scale=1"><meta charset="utf-8"><title>教官マイページ</title><style>body{font:16px system-ui;background:#f6f7fa;color:#182230;margin:0;padding:20px}main{max-width:720px;margin:auto}.card{background:white;border-radius:14px;padding:18px;margin:14px 0;box-shadow:0 1px 5px #ddd}button,a.btn{display:inline-block;background:#5865f2;color:white;border:0;padding:12px 18px;border-radius:9px;text-decoration:none}small{color:#667085}</style><main><h2>🚓 教官マイページ <small>v${APP_VERSION}</small></h2><div id="body" class="card">読み込み中…</div><p><a class="btn" href="/instructor/discord/login">Discordでログイン</a> <a class="btn" href="/passkey/instructor">パスキー認証</a> <button onclick="logout()">ログアウト</button></p></main><script>
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function load(){const r=await fetch('/api/instructor/me');const d=await r.json();const el=document.getElementById('body');if(!r.ok){el.textContent='教官として未連携です。管理者にDiscord IDの登録を依頼してください。';return;}el.innerHTML='<h3>'+esc(d.name)+'（'+esc(d.rank)+'）</h3><h4>担当研修・予約</h4>'+(d.reservations.length?d.reservations.map(x=>'<div class="card"><b>'+esc(x.title)+'</b><p>'+esc(x.confirmed_date)+' '+esc(x.confirmed_time)+' / '+esc(x.player_name)+'</p><small>状態：'+esc(x.status)+'</small></div>').join(''):'担当研修はありません。');}
async function logout(){await fetch('/api/instructor/logout',{method:'POST'});location.href='/instructor';}load();</script></html>`}
async function notifyInstructor(env,name,lines){
 if(!name)return;
 await ensureInstructorDiscord(env);
 const i=await env.DB.prepare('SELECT discord_user_id FROM instructors WHERE name=? COLLATE NOCASE').bind(name).first();
 if(i?.discord_user_id)try{await sendDiscordDM(env,i.discord_user_id,lines)}catch(_){}
}
function discordRedirect(request){return new URL('/admin/discord/callback',request.url).toString()}
function oauthCookie(value,age){return `lomita_discord_state=${value}; Max-Age=${age}; Path=/admin/discord; HttpOnly; Secure; SameSite=Lax`}
function redirectAdmin(path,headers={}){return new Response(null,{status:302,headers:{location:path,'cache-control':'no-store',...headers}})}
async function discordLoginStart(request,env){
 if(!env.DISCORD_CLIENT_ID||!env.DISCORD_CLIENT_SECRET)return json({error:'Discord OAuth設定がありません'},503);
 const state=adminRandomHex();
 const q=new URLSearchParams({client_id:String(env.DISCORD_CLIENT_ID),redirect_uri:discordRedirect(request),response_type:'code',scope:'identify',state,prompt:'consent'});
 return redirectAdmin('https://discord.com/oauth2/authorize?'+q.toString(),{'set-cookie':oauthCookie(state,600)});
}
async function discordLoginCallback(request,env){
 const u=new URL(request.url),state=u.searchParams.get('state')||'',code=u.searchParams.get('code')||'';
 const cookie=(request.headers.get('cookie')||'').match(/(?:^|;\s*)lomita_discord_state=([a-f0-9]{64})/);
 const clear=oauthCookie('',0);
 if(!cookie||!state||state!==cookie[1]||!code)return redirectAdmin('/admin?discord_error=state',{'set-cookie':clear});
 try{
  const response=await fetch('https://discord.com/api/v10/oauth2/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:String(env.DISCORD_CLIENT_ID),client_secret:String(env.DISCORD_CLIENT_SECRET),grant_type:'authorization_code',code,redirect_uri:discordRedirect(request)})});
  if(!response.ok)throw Error('token');
  const token=await response.json();
  const profileResponse=await fetch('https://discord.com/api/v10/users/@me',{headers:{authorization:'Bearer '+token.access_token}});
  if(!profileResponse.ok)throw Error('profile');
  const profile=await profileResponse.json();
  if(!/^\d{15,25}$/.test(String(profile.id||'')))throw Error('profile');
  await ensureDiscordAdmins(env);
  let account=await env.DB.prepare('SELECT * FROM admin_accounts WHERE discord_user_id=?').bind(String(profile.id)).first();
  if(!account){
   const count=await env.DB.prepare('SELECT COUNT(*) n FROM admin_accounts').first();
   const role='manager';
   const username='discord_'+profile.id;
   await env.DB.prepare('INSERT OR IGNORE INTO admin_accounts(username,display_name,role,salt,password_hash,active,discord_user_id) VALUES(?,?,?,?,?,0,?)').bind(username,String(profile.global_name||profile.username||'Discordユーザー').slice(0,80),role,'discord-only','disabled',String(profile.id)).run();
   account=await env.DB.prepare('SELECT * FROM admin_accounts WHERE discord_user_id=?').bind(String(profile.id)).first();
  }
  await ensureInstructorDiscord(env);
  const linked=await env.DB.prepare('SELECT MIN(id) id FROM instructors WHERE discord_user_id=? HAVING COUNT(*)=1').bind(String(profile.id)).first();
  if(account.role!=='owner' && linked && !account.active){await env.DB.prepare('UPDATE admin_accounts SET active=1 WHERE id=?').bind(account.id).run();account.active=1;}
  if(account.role!=='owner' && !linked && Number((await env.DB.prepare("SELECT COUNT(*) n FROM admin_accounts WHERE role='owner' AND active=1").first())?.n||0)>0)return teacherRegistrationStart(env,profile,clear);
  if(!account?.active){
   const ownerCount=await env.DB.prepare("SELECT COUNT(*) n FROM admin_accounts WHERE role='owner' AND active=1").first();
   if(Number(ownerCount?.n||0)===0){
    const claim=adminRandomHex();
    await env.DB.prepare('INSERT INTO discord_owner_claims(token_hash,account_id,expires_at) VALUES(?,?,?)').bind(await adminDigest(claim),account.id,Date.now()+600000).run();
    const headers=new Headers({location:'/admin?discord_claim=1','cache-control':'no-store'});
    headers.append('set-cookie',clear);
    headers.append('set-cookie',`lomita_discord_claim=${claim}; Max-Age=600; Path=/api/admin/discord/claim-owner; HttpOnly; Secure; SameSite=Strict`);
    return new Response(null,{status:302,headers});
   }
   return redirectAdmin('/admin?discord_pending=1',{'set-cookie':clear});
  }
  const session=adminRandomHex(),expires=Date.now()+DISCORD_SESSION_MS;
  await env.DB.prepare('INSERT INTO admin_login_sessions(token_hash,account_id,expires_at) VALUES(?,?,?)').bind(await adminDigest(session),account.id,expires).run();
  await pkTicket(env,"admin",session);
  const headers=new Headers({location:'/passkey/admin','cache-control':'no-store'});
  headers.append('set-cookie',clear);headers.append('set-cookie',adminCookie(session,DISCORD_SESSION_SECONDS));
  return new Response(null,{status:302,headers});
 }catch(e){return redirectAdmin('/admin?discord_error=auth',{'set-cookie':clear})}
}
function adminRandomHex(){return Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('')}
async function adminDigest(s){return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))),x=>x.toString(16).padStart(2,'0')).join('')}
async function adminPasswordHash(password,salt){
 const material=await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveBits']);
 const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode(salt),iterations:210000,hash:'SHA-256'},material,256);
 return Array.from(new Uint8Array(bits),x=>x.toString(16).padStart(2,'0')).join('');
}
async function individualAdminSession(request,env){
 await ensureAdminAccounts(env);
 const match=(request.headers.get('cookie')||'').match(/(?:^|;\s*)lomita_admin_v2=([a-f0-9]{64})/);
 if(!match)return null;
 const hash=await adminDigest(match[1]);
 const row=await env.DB.prepare(`SELECT a.id,a.username,a.display_name,a.role FROM admin_login_sessions s JOIN admin_accounts a ON a.id=s.account_id WHERE s.token_hash=? AND s.expires_at>? AND a.active=1`).bind(hash,Date.now()).first();
 if(!row||row.role==='owner')return row||null;
 await ensureInstructorDiscord(env);await ensureDiscordAdmins(env);
 const linked=await env.DB.prepare("SELECT MIN(i.id) id FROM instructors i JOIN admin_accounts a ON a.discord_user_id=i.discord_user_id WHERE a.id=? HAVING COUNT(*)=1").bind(row.id).first();
 return linked?{...row,role:'instructor'}:null;
}
const adminCookie=(token,maxAge)=>`lomita_admin_v2=${token}; Max-Age=${maxAge}; Path=/; HttpOnly; Secure; SameSite=Strict`;

async function ensureTraineeProfiles(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS trainee_profiles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      player_name TEXT NOT NULL,
      discord_id TEXT NOT NULL UNIQUE COLLATE NOCASE,
      affiliation TEXT DEFAULT '',
      rank TEXT DEFAULT '',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  const info = await env.DB.prepare("PRAGMA table_info(trainee_profiles)").all();
  const cols = (info.results || []).map(x => String(x.name || "").toLowerCase());
  for(const [name,def] of [["retired_at","TEXT DEFAULT ''"],["retired_by","TEXT DEFAULT ''"],["retired_reason","TEXT DEFAULT ''"],["session_revoked_at","INTEGER DEFAULT 0"]]){
    if(!cols.includes(name)){try{await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN "+name+" "+def).run()}catch(e){const check=await env.DB.prepare("PRAGMA table_info(trainee_profiles)").all();if(!check.results.some(c=>c.name===name))throw e}}
  }
  if (!cols.includes("login_name")) {
    try { await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN login_name TEXT DEFAULT ''").run(); } catch (_) {}
  }
  if (!cols.includes("password_hash")) {
    try { await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN password_hash TEXT DEFAULT ''").run(); } catch (_) {}
  }
  if (!cols.includes("password_salt")) {
    try { await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN password_salt TEXT DEFAULT ''").run(); } catch (_) {}
  }
  if (!cols.includes("discord_user_id")) {
    try { await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN discord_user_id TEXT DEFAULT ''").run(); } catch (_) {}
  }
  if (!cols.includes("admin_memo")) {
    try { await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN admin_memo TEXT DEFAULT ''").run(); } catch (_) {}
  }
  if (!cols.includes("handoff_memo")) {
    try { await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN handoff_memo TEXT DEFAULT ''").run(); } catch (_) {}
  }
  if (!cols.includes("all_completed_at")) {
    try { await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN all_completed_at TEXT DEFAULT ''").run(); } catch (_) {}
  }
  if (!cols.includes("training_deadline_extension_days")) {
    try { await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN training_deadline_extension_days INTEGER DEFAULT 0").run(); } catch (_) {}
  }
  if (!cols.includes("training_deadline_extension_cycle")) {
    try { await env.DB.prepare("ALTER TABLE trainee_profiles ADD COLUMN training_deadline_extension_cycle TEXT DEFAULT ''").run(); } catch (_) {}
  }


}

async function getFullyCompletedTraineeKeys(env){
  await ensureTraineeProfiles(env);
  const q=await env.DB.prepare(`
    SELECT player_name,discord_id,login_name
    FROM trainee_profiles
    WHERE trim(COALESCE(all_completed_at,''))<>''
  `).all();

  const keys=new Set();
  for(const row of (q.results||[])){
    for(const value of [row.discord_id,row.login_name,row.player_name]){
      const key=String(value||"").trim().toLowerCase();
      if(key)keys.add(key);
    }
  }
  return keys;
}

function randomToken(bytes=16){
  const a=new Uint8Array(bytes);crypto.getRandomValues(a);return b64url(a);
}
async function traineePasswordHash(password,salt){
  const data=new TextEncoder().encode("lomita-trainee:"+salt+":"+password);
  return b64url(await crypto.subtle.digest("SHA-256",data));
}
async function traineeSessionSignature(secret,id,expires){
  const data=new TextEncoder().encode("lomita-trainee-session:"+id+":"+expires+":"+secret);
  return b64url(await crypto.subtle.digest("SHA-256",data));
}
async function createTraineeSessionCookie(env,profileId){
  const expires=Date.now()+12*60*60*1000;
  const secret=env.TRAINEE_SESSION_SECRET||env.ADMIN_PASSWORD||"lomita-trainee-session";
  const sig=await traineeSessionSignature(secret,String(profileId),String(expires));
  return `lomita_trainee=${profileId}.${expires}.${sig}; Max-Age=43200; HttpOnly; Secure; SameSite=Strict; Path=/`;
}



const DEFAULT_TRAINING_POLICY=`【LOMITA POLICE 研修ポリシー】

1. 予約確定後の無断欠席は禁止します。
2. 遅刻・欠席する場合は、可能な限り事前に連絡してください。
3. 研修中は担当教官の指示に従ってください。
4. 研修の妨害、過度な私語、進行を妨げる行為は禁止します。
5. 修了基準に達しない場合、再受講となる場合があります。
6. 欠席・遅刻・不適切な受講が続く場合、研修申請を制限する場合があります。
7. 研修内容・修了判定の最終判断は、担当教官および研修管理本部が行います。
8. 代理受講、不正受講、虚偽申請は禁止します。
9. 予約枠の確保のみを目的とした申請は禁止します。`;



async function ensureExamAudit321(env){
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS exam_audit321(id INTEGER PRIMARY KEY AUTOINCREMENT,reservation_id INTEGER NOT NULL, actor TEXT NOT NULL, actor_key TEXT NOT NULL, at TEXT NOT NULL, old_result TEXT, new_result TEXT, old_score INTEGER,new_score INTEGER,reason TEXT,player TEXT,title TEXT)`).run();
}
function examAuditStatement321(env,id,actor,before,result,score,reason){
 return env.DB.prepare('INSERT INTO exam_audit321(reservation_id,actor,actor_key,at,old_result,new_result,old_score,new_score,reason,player,title) VALUES(?,?,?,?,?,?,?,?,?,?,?)').bind(id,String(actor.display_name||actor.name||actor.username||'記録なし'),String(actor.discord_user_id||((actor.username?'account:':'instructor:')+actor.id)),new Date().toISOString(),String(before.exam_result||''),result,before.exam_score??null,score,reason,String(before.player_name||''),String(before.title||''));
}
function examTime321(at){return at?new Date(at).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo',hour12:false})+' JST':'記録なし';}
async function ensureExamPassNotificationLog(env){
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS exam_pass_notification_log(
      reservation_id INTEGER PRIMARY KEY,
      sent_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();
}

async function sendExamPassDiscordNotification(env,reservationId){
  const webhook=String(env.DISCORD_EXAM_PASS_WEBHOOK_URL||"").trim();
  if(!webhook)return {ok:false,skipped:true,reason:"no_webhook"};

  await ensureExamPassNotificationLog(env);

  const already=await env.DB.prepare(
    "SELECT reservation_id FROM exam_pass_notification_log WHERE reservation_id=?"
  ).bind(Number(reservationId)).first();
  if(already)return {ok:true,skipped:true,reason:"already_sent"};

  const row=await env.DB.prepare(`
    SELECT r.id,r.status,r.player_name,r.assigned_instructor,r.completed_at,
           r.confirmed_date,r.confirmed_time,r.exam_result,r.exam_score,
           COALESCE(t.title,'試験') AS training_title
    FROM reservations r
    LEFT JOIN trainings t ON t.id=r.training_id
    WHERE r.id=?
  `).bind(Number(reservationId)).first();

  if(!row)return {ok:false,skipped:true,reason:"not_found"};

  const result=String(row.exam_result||"").trim().toLowerCase();
  const passValues=new Set(["pass","passed","合格","ok","success"]);
  if(row.status!=="completed" || !passValues.has(result))return {ok:false,skipped:true,reason:"not_pass"};

  const trainingTitle=String(row.training_title||"").trim();
  if(!isFinalEmploymentExamTitle(trainingTitle)){
    return {ok:false,skipped:true,reason:"not_final_recruitment_exam"};
  }

  await ensureExamAudit321(env);
  const audit=await env.DB.prepare("SELECT actor,at FROM exam_audit321 WHERE reservation_id=? AND new_result='pass' AND COALESCE(old_result,'')<>'pass' ORDER BY id DESC LIMIT 1").bind(Number(reservationId)).first();
  const passedAt=examTime321(audit?.at);
  const content=[
    "📋 **本採用試験 合格記録**",
    "",
    `**研修生：** ${String(row.player_name||"研修生")}`,
    `**試験：** ${String(row.training_title||"試験")}`,
    `**点数：** ${row.exam_score===null||row.exam_score===undefined||row.exam_score===""?"未入力":String(row.exam_score)+"点"}`,
    `**担当教官：** ${String(row.assigned_instructor||"未設定")}`,
    `**合格処理者：** ${audit?.actor||"記録なし"}`,
    `**合格処理日時：** ${passedAt}`,
    `**予約ID：** ${Number(row.id||0)}`
  ].join("\n");

  const r=await fetch(webhook,{
    method:"POST",
    headers:{"content-type":"application/json"},
    body:JSON.stringify({
      content,
      allowed_mentions:{parse:[]}
    })
  });

  if(!r.ok)return {ok:false,status:r.status};

  await env.DB.prepare(
    "INSERT OR IGNORE INTO exam_pass_notification_log(reservation_id,sent_at) VALUES(?,CURRENT_TIMESTAMP)"
  ).bind(Number(reservationId)).run();

  return {ok:true,sent:true};
}

async function safeExamPassNotify(env,id){
  try{return await sendExamPassDiscordNotification(env,id)}catch(e){console.error("exam pass notification failed",id);return {ok:false,reason:"send_or_log_failed"};}
}

async function ensureSystemSettings(env){
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS system_settings(
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();
}

async function getMaintenanceState(env){
 await ensureSystemSettings(env);
 const rows=(await env.DB.prepare("SELECT key,value,updated_at FROM system_settings WHERE key IN ('maintenance_mode','maintenance_reason324','maintenance_end324')").all()).results||[];
 const m=new Map(rows.map(x=>[x.key,x]));
 return {enabled:m.get('maintenance_mode')?.value==='1',updated_at:m.get('maintenance_mode')?.updated_at||'',reason:m.get('maintenance_reason324')?.value||'',end_at:m.get('maintenance_end324')?.value||''};
}


async function announceVersionUpdateIfNeeded(env){
  const webhook=String(env.DISCORD_UPDATE_WEBHOOK_URL||"").trim();
  if(!webhook)return {ok:false,skipped:true,reason:"no_webhook"};

  await ensureSystemSettings(env);

  // 同時アクセス対策:
  // Versionごとのロックキーを先にD1へINSERTする。
  // INSERT OR IGNOREで最初の1リクエストだけがchanges=1になり投稿権を得る。
  const lockKey=`discord_update_lock_${APP_VERSION}`;
  const lockResult=await env.DB.prepare(`
    INSERT OR IGNORE INTO system_settings(key,value,updated_at)
    VALUES(?, 'sending', CURRENT_TIMESTAMP)
  `).bind(lockKey).run();

  const acquired=Number(lockResult?.meta?.changes||0)>0;
  if(!acquired){
    return {ok:true,skipped:true,reason:"already_locked_or_announced"};
  }

  const jst=new Date(Date.now()+9*60*60*1000);
  const y=jst.getUTCFullYear();
  const m=String(jst.getUTCMonth()+1).padStart(2,"0");
  const d=String(jst.getUTCDate()).padStart(2,"0");
  const hh=String(jst.getUTCHours()).padStart(2,"0");
  const mm=String(jst.getUTCMinutes()).padStart(2,"0");
  const updatedAt=`${y}-${m}-${d} ${hh}:${mm} JST`;

  const content=[
    "🛠️ **LOMITA POLICE 研修管理システム 更新**",
    "",
    `**Version ${APP_VERSION}**`,
    `**更新日時：** ${updatedAt}`,
    "",
    "**今回の更新内容**",
    ...APP_CHANGELOG.map(x=>`・${x}`)
  ].join("\n");

  try{
    const r=await fetch(webhook,{
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify({
        content,
        allowed_mentions:{parse:[]}
      })
    });

    if(!r.ok){
      // 失敗時はロックを外して、次回アクセスで再試行できるようにする。
      await env.DB.prepare("DELETE FROM system_settings WHERE key=?").bind(lockKey).run();
      return {ok:false,status:r.status};
    }

    await env.DB.prepare(`
      UPDATE system_settings
      SET value='sent', updated_at=CURRENT_TIMESTAMP
      WHERE key=?
    `).bind(lockKey).run();

    await env.DB.prepare(`
      INSERT INTO system_settings(key,value,updated_at)
      VALUES('discord_update_announced_version',?,CURRENT_TIMESTAMP)
      ON CONFLICT(key) DO UPDATE SET
        value=excluded.value,
        updated_at=CURRENT_TIMESTAMP
    `).bind(APP_VERSION).run();

    return {ok:true,announced:true,version:APP_VERSION};
  }catch(e){
    try{
      await env.DB.prepare("DELETE FROM system_settings WHERE key=?").bind(lockKey).run();
    }catch(_){}
    return {ok:false,error:String(e?.message||e)};
  }
}

async function ensureMaintenance324(env){
 await ensureSystemSettings(env);
 await env.DB.batch([
 env.DB.prepare("CREATE TABLE IF NOT EXISTS maintenance_history324(id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,reason TEXT NOT NULL,end_at TEXT NOT NULL)"),
 env.DB.prepare("CREATE TABLE IF NOT EXISTS system_errors324(id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL,area TEXT NOT NULL,method TEXT NOT NULL,status INTEGER NOT NULL)")
 ]);
}
async function setMaintenanceState(env,enabled,reason,endAt,actor){
 await ensureMaintenance324(env);
 const previous=await getMaintenanceState(env);
 if(!enabled){reason=previous.reason;endAt=previous.end_at}
 const statement=(key,value)=>env.DB.prepare("INSERT INTO system_settings(key,value,updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=CURRENT_TIMESTAMP").bind(key,value);
 await env.DB.batch([
 env.DB.prepare("INSERT INTO maintenance_history324(at,actor,action,reason,end_at) VALUES(?,?,?,?,?)").bind(new Date().toISOString(),String(actor.display_name||actor.username||'管理者')+' (#'+actor.id+')',enabled?(previous.enabled?'update':'start'):'end',reason,endAt),
 statement('maintenance_mode',enabled?'1':'0'),statement('maintenance_reason324',enabled?reason:''),statement('maintenance_end324',enabled?endAt:'')
 ]);
 return getMaintenanceState(env);
}
function maintenanceEscape324(v){return String(v||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function maintenancePage(state={}){
 const eta=state.end_at&&Number.isFinite(Date.parse(state.end_at))?new Date(state.end_at).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'} )+' JST':'未定';
 return '<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>メンテナンス中 | LOMITA POLICE</title><style>*{box-sizing:border-box}body{margin:0;background:#f1f4f8;color:#142b49;font:15px system-ui,sans-serif}header{background:#142b49;color:white;padding:22px}header small{color:#d9bd78;letter-spacing:2px}header h2{font-size:21px;margin:5px 0}main{max-width:480px;margin:32px auto;padding:0 16px}article{background:white;padding:28px 22px;text-align:center;border-radius:14px;box-shadow:0 3px 16px #142b4910}.symbol{width:68px;height:68px;margin:auto;display:grid;place-items:center;border-radius:50%;background:#fff3df;color:#986413;font-size:32px}h1{font-size:24px}p{color:#475569;line-height:1.8;overflow-wrap:anywhere;white-space:pre-wrap}hr{border:0;border-top:1px solid #dce3eb;margin:22px 0}small,footer{font-size:12px;color:#64748b}footer{text-align:center;margin:20px}a{display:inline-block;color:#142b49;padding:12px}</style><header><small>LOMITA POLICE</small><h2>研修管理本部</h2></header><main><article><div class="symbol" aria-hidden="true">🛠</div><h1>メンテナンス中</h1><p>現在、システムのメンテナンスを実施しております。</p><p>'+maintenanceEscape324(state.reason)+'</p><hr><small>メンテナンス終了予定</small><h2>'+maintenanceEscape324(eta)+'</h2><p>ご不便をおかけします。管理者による解除後に通常利用へ戻ります。</p><small>SERVICE UNAVAILABLE / 503</small><div><a href="/admin">管理者ログイン</a></div></article><footer>LOMITA POLICE｜Version '+APP_VERSION+'</footer></main></html>';
}
function maintenanceEntry324(path,method){
 if(method==='GET'&&['/api/version','/api/maintenance','/admin','/admin/discord/login','/admin/discord/callback','/passkey/admin'].includes(path))return true;
 return method==='POST'&&['/api/admin/login','/api/admin/logout','/api/admin/setup','/api/passkey/admin/login-options','/api/passkey/admin/login-finish'].includes(path);
}
async function maintenanceDenied324(request,env){
 const path=new URL(request.url).pathname;
 if(maintenanceEntry324(path,request.method))return null;
 const state=await getMaintenanceState(env);
 if(!state.enabled)return null;
 const actor=await individualAdminSession(request,env);
 if(actor?.role==='owner')return null;
 const headers={'cache-control':'no-store','retry-after':'300','content-type':path.startsWith('/api/')?'application/json; charset=utf-8':'text/html; charset=utf-8'};
 return new Response(path.startsWith('/api/')?JSON.stringify({error:'maintenance',message:'現在メンテナンス中です',end_at:state.end_at}):maintenancePage(state),{status:503,headers});
}
async function cleanupSessions324(env){
 const specs=[['admin_login_sessions','expires_at'],['instructor_sessions','expires_at'],['passkey_challenges','expires'],['passkey_enrollment','expires'],['teacher_registration_tokens','expires_at'],['discord_owner_claims','expires_at']];
 const tables=new Set(((await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table'").all()).results||[]).map(x=>x.name));
 const statements=specs.filter(x=>tables.has(x[0])).map(x=>env.DB.prepare('DELETE FROM '+x[0]+' WHERE '+x[1]+'<=?').bind(Date.now()));
 const result=statements.length?await env.DB.batch(statements):[];
 return result.reduce((n,x)=>n+Number(x.meta?.changes||0),0);
}
async function diagnostics324(env){
 const result={database:'ok',checks:[],storage_bytes:null};
 await env.DB.prepare('SELECT 1 AS ok').first();
 const tests=[
 ['予約の研修参照切れ',"SELECT COUNT(*) n FROM reservations r LEFT JOIN trainings t ON t.id=r.training_id WHERE t.id IS NULL"],
 ['退職者の未処理予約',"SELECT COUNT(*) n FROM reservations r JOIN trainee_profiles p ON lower(trim(r.discord_id))=lower(trim(p.discord_id)) WHERE COALESCE(p.retired_at,'')<>'' AND r.status IN ('pending','reserved')"],
 ['管理者セッションの参照切れ',"SELECT COUNT(*) n FROM admin_login_sessions s LEFT JOIN admin_accounts a ON a.id=s.account_id WHERE a.id IS NULL"]
 ];
 for(const [label,sql] of tests){try{const row=await env.DB.prepare(sql).first();result.checks.push({label,count:Number(row.n)})}catch(e){result.checks.push({label,count:null})}}
 try{const a=await env.DB.prepare('PRAGMA page_count').first(),b=await env.DB.prepare('PRAGMA page_size').first();if(Number(a?.page_count)>0&&Number(b?.page_size)>0)result.storage_bytes=Number(a.page_count)*Number(b.page_size)}catch(e){}
 return result;
}
async function backupList324(env){
 if(!env.BACKUPS)return {configured:false,items:[]};
 let cursor;const items=[];let truncated=false;
 for(let page=0;page<5;page++){const r=await env.BACKUPS.list({prefix:'training/',limit:1000,...(cursor?{cursor}:{})});items.push(...r.objects.map(x=>({key:x.key,size:x.size,uploaded:x.uploaded})));truncated=!!r.truncated;if(!r.truncated||!r.cursor)break;cursor=r.cursor}
 items.sort((a,b)=>new Date(b.uploaded)-new Date(a.uploaded));
 return {configured:true,items:items.slice(0,30),truncated};
}
async function logSystemError324(env,request,status){
 try{
 await ensureMaintenance324(env);
 const p=new URL(request.url).pathname;
 const area=p.startsWith('/api/admin/')?'admin-api':p.startsWith('/api/')?'public-api':p.startsWith('/admin')?'admin-page':p.startsWith('/instructor')?'instructor-page':'public-page';
 await env.DB.prepare("INSERT INTO system_errors324(at,area,method,status) VALUES(?,?,?,?)").bind(new Date().toISOString(),area,request.method,status).run();
 }catch(e){console.error('system error log failed')}
}

async function ensureTrainingPolicy(env){
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS training_policy (
    id INTEGER PRIMARY KEY CHECK(id=1),
    body TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`).run();
  const row=await env.DB.prepare("SELECT id FROM training_policy WHERE id=1").first();
  if(!row)await env.DB.prepare("INSERT INTO training_policy(id,body) VALUES(1,?)").bind(DEFAULT_TRAINING_POLICY).run();
}
async function getTrainingPolicy(env){
  await ensureTrainingPolicy(env);
  const row=await env.DB.prepare("SELECT body,updated_at FROM training_policy WHERE id=1").first();
  return {body:String(row?.body||DEFAULT_TRAINING_POLICY),updated_at:String(row?.updated_at||"")};
}

async function ensureReservationNotifications(env){
  try{
    const q=await env.DB.prepare("PRAGMA table_info(reservations)").all();
    const cols=(q.results||[]).map(x=>String(x.name||""));
    if(!cols.includes("reminder_sent_at")){
      try{await env.DB.prepare("ALTER TABLE reservations ADD COLUMN reminder_sent_at TEXT DEFAULT ''").run()}catch(_){}
    }
    if(!cols.includes("completed_at")){
      try{await env.DB.prepare("ALTER TABLE reservations ADD COLUMN completed_at TEXT DEFAULT ''").run()}catch(_){}
    }
    if(!cols.includes("same_day_reminder_sent_at")){
      try{await env.DB.prepare("ALTER TABLE reservations ADD COLUMN same_day_reminder_sent_at TEXT DEFAULT ''").run()}catch(_){}
    }
    if(!cols.includes("exam_result")){
      try{await env.DB.prepare("ALTER TABLE reservations ADD COLUMN exam_result TEXT DEFAULT ''").run()}catch(_){}
    }
    if(!cols.includes("exam_score")){
      try{await env.DB.prepare("ALTER TABLE reservations ADD COLUMN exam_score INTEGER").run()}catch(_){}
    }
    if(!cols.includes("pending_announce_sent_at")){
      try{await env.DB.prepare("ALTER TABLE reservations ADD COLUMN pending_announce_sent_at TEXT DEFAULT ''").run()}catch(_){}
    }
    if(!cols.includes("training_started_at")){
      try{await env.DB.prepare("ALTER TABLE reservations ADD COLUMN training_started_at TEXT DEFAULT ''").run()}catch(_){}
    }
  }catch(_){}
}

async function sendDiscordDM(env,userId,lines){
  const token=String(env.DISCORD_BOT_TOKEN||"").trim();
  userId=String(userId||"").trim();
  if(!token)return {ok:false,skipped:true,reason:"bot_token_missing"};
  if(!/^\d{15,25}$/.test(userId))return {ok:false,skipped:true,reason:"invalid_user_id"};
  const headers={"authorization":"Bot "+token,"content-type":"application/json"};

  try{
    const dmRes=await fetch("https://discord.com/api/v10/users/@me/channels",{
      method:"POST",headers,body:JSON.stringify({recipient_id:userId})
    });
    if(!dmRes.ok)return {ok:false,status:dmRes.status,step:"create_dm"};
    const dm=await dmRes.json().catch(()=>({}));
    const channelId=String(dm.id||"");
    if(!channelId)return {ok:false,status:0,step:"create_dm"};

    const msgRes=await fetch("https://discord.com/api/v10/channels/"+channelId+"/messages",{
      method:"POST",headers,
      body:JSON.stringify({content:lines.join("\n"),allowed_mentions:{parse:[]}})
    });
    if(!msgRes.ok)return {ok:false,status:msgRes.status,step:"send_message"};
    return {ok:true,status:msgRes.status};
  }catch(_){
    return {ok:false,status:0,step:"exception"};
  }
}

async function sendReservationConfirmedDM(env,payload){
  return await sendDiscordDM(env,payload.discord_user_id,[
    "✅ **研修予約が確定しました**",
    "",
    "**研修**："+String(payload.training_title||"研修"),
    "**確定日時**："+String(payload.confirmed_datetime||"未設定"),
    "**担当教官**："+String(payload.assigned_instructor||"未設定"),
    "",
    "当日は時間に余裕を持ってご参加ください。"
  ]);
}

async function sendConfirmedReservationDiscordAnnouncement(env,payload){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
  if(!webhook)return {ok:false,skipped:true,reason:"webhook_not_configured"};
  const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
  const mention=roleId?`<@&${roleId}> `:"";
  const content=[
    `${mention}✅ **研修予約が確定しました**`,
    "",
    `**研修**：${String(payload.training_title||"研修")}`,
    `**研修生**：${String(payload.player_name||"研修生")}`,
    `**確定日時**：${String(payload.confirmed_datetime||"未設定")}`,
    `**担当教官**：${String(payload.assigned_instructor||"未設定")}`,
    "",
    "担当教官は研修予定をご確認ください。"
  ].join("\n");
  try{
    const r=await fetch(webhook,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({content,allowed_mentions:roleId?{roles:[roleId]}:{parse:[]}})});
    return {ok:r.ok,status:r.status};
  }catch(err){return {ok:false,error:String(err?.message||err)};}
}

async function sendReservationReapprovedDM(env,payload){
  return await sendDiscordDM(env,payload.discord_user_id,[
    "🔁 **研修予約が別候補で再承認されました**",
    "",
    "**研修**："+String(payload.training_title||"研修"),
    "**変更前**："+String(payload.old_datetime||"未設定"),
    "**新しい確定日時**："+String(payload.new_datetime||"未設定"),
    "**担当教官**："+String(payload.assigned_instructor||"未設定"),
    "",
    "新しい確定日時をご確認ください。"
  ]);
}

async function sendReservationChangedDM(env,payload){
  const lines=[
    "🔄 **研修予約の内容が変更されました**",
    "",
    "**研修**："+String(payload.training_title||"研修")
  ];
  if(payload.old_datetime || payload.new_datetime){
    lines.push("**日時**："+String(payload.old_datetime||"未設定")+" → "+String(payload.new_datetime||"未設定"));
  }
  if(payload.old_instructor !== payload.new_instructor){
    lines.push("**担当教官**："+String(payload.old_instructor||"未設定")+" → "+String(payload.new_instructor||"未設定"));
  }
  lines.push("","変更後の内容をご確認ください。");
  return await sendDiscordDM(env,payload.discord_user_id,lines);
}

async function sendReservationExpiredDM(env,payload){
  return await sendDiscordDM(env,payload.discord_user_id,[
    "⏰ **研修申請の希望日時を過ぎました**",
    "",
    "**研修**："+String(payload.training_title||"研修"),
    "",
    "担当教官が決まらないまま、登録されていた希望日時を過ぎました。",
    "**お手数ですが、あらためて希望日時を選んで再申請してください。**"
  ]);
}

async function sendReservationCancelledDM(env,payload){
  return await sendDiscordDM(env,payload.discord_user_id,[
    "❌ **研修予約がキャンセルされました**",
    "",
    "**研修**："+String(payload.training_title||"研修"),
    "**予定日時**："+String(payload.confirmed_datetime||"未設定"),
    "**担当教官**："+String(payload.assigned_instructor||"未設定"),
    "",
    "必要な場合は、研修生ポータルから改めて申請してください。"
  ]);
}

async function sendViolationTestResultDM(env,payload){
  if(String(payload.exam_result)==="pass"){
    return await sendDiscordDM(env,payload.discord_user_id,[
      "✅ **違反テスト 合格**",
      "",
      "**研修生**："+String(payload.player_name||"研修生"),
      "**試験**："+String(payload.training_title||"違反テスト"),
      "",
      "合格おめでとうございます。",
      "**次の研修も頑張ってください。**"
    ]);
  }

  if(String(payload.exam_result)==="fail"){
    return await sendDiscordDM(env,payload.discord_user_id,[
      "📘 **違反テスト 不合格**",
      "",
      "**研修生**："+String(payload.player_name||"研修生"),
      "**試験**："+String(payload.training_title||"違反テスト"),
      "",
      "再度内容を復習し、教官の指示に従って再受験をお願いします。"
    ]);
  }

  return {ok:false,skipped:true,reason:"invalid_violation_result"};
}

async function sendFinalEmploymentExamResultDM(env,payload){
  const score=payload.exam_score===null || payload.exam_score===undefined || payload.exam_score===""
    ? ""
    : String(payload.exam_score)+" / 100点";

  if(String(payload.exam_result)==="pass"){
    const lines=[
      "🎉 **本採用試験 合格**",
      "",
      "**研修生**："+String(payload.player_name||"研修生"),
      "**試験**："+String(payload.training_title||"本採用試験")
    ];
    if(score)lines.push("**得点**："+score);
    lines.push(
      "",
      "おめでとうございます。",
      "**正式にLOMITA POLICEへ本採用となりました。**",
      "今後も警察官としての責任と自覚を持ち、日々の業務に励んでください。"
    );
    return await sendDiscordDM(env,payload.discord_user_id,lines);
  }

  if(String(payload.exam_result)==="fail"){
    const lines=[
      "📘 **本採用試験 不合格**",
      "",
      "**研修生**："+String(payload.player_name||"研修生"),
      "**試験**："+String(payload.training_title||"本採用試験")
    ];
    if(score)lines.push("**得点**："+score);
    lines.push(
      "",
      "再度内容を復習し、教官の指示に従って再受験をお願いします。"
    );
    return await sendDiscordDM(env,payload.discord_user_id,lines);
  }

  return {ok:false,skipped:true,reason:"invalid_exam_result"};
}

async function sendReservationStatusDM(env,payload){
  const status=String(payload.status||"");
  if(status==="completed"){
    return await sendDiscordDM(env,payload.discord_user_id,[
      "🎓 **研修を修了しました**",
      "",
      "**研修**："+String(payload.training_title||"研修"),
      "**受講日時**："+String(payload.confirmed_datetime||"未設定"),
      "**担当教官**："+String(payload.assigned_instructor||"未設定"),
      "",
      "お疲れさまでした。研修進捗表にも修了として反映されます。"
    ]);
  }
  if(status==="retake"){
    return await sendDiscordDM(env,payload.discord_user_id,[
      "🔁 **再受講が必要です**","",
      "**研修**："+String(payload.training_title||"研修"),
      "**受講日時**："+String(payload.confirmed_datetime||"未設定"),
      "**担当教官**："+String(payload.assigned_instructor||"未設定"),"",
      "この研修は未修了です。研修生ポータルから再度申請してください。"
    ]);
  }
  if(status==="absent"){
    return await sendDiscordDM(env,payload.discord_user_id,[
      "⚠️ **研修が欠席として登録されました**",
      "",
      "**研修**："+String(payload.training_title||"研修"),
      "**予定日時**："+String(payload.confirmed_datetime||"未設定"),
      "**担当教官**："+String(payload.assigned_instructor||"未設定"),
      "",
      "必要に応じて、研修管理画面から再度申請してください。"
    ]);
  }
  return {ok:false,skipped:true,reason:"unsupported_status"};
}

async function sendExpiredPendingDiscordAnnouncement(env,rows){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
  if(!webhook || !rows?.length)return {ok:false,skipped:true};

  const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
  const validRoleId=/^\d{15,25}$/.test(roleId);

  const fields=rows.slice(0,10).map((r,i)=>({
    name:(i+1)+". "+String(r.training_title||"研修"),
    value:"研修生："+String(r.player_name||"研修生")+
      "\n最終希望日時："+String(r.last_preference||"未登録"),
    inline:false
  }));

  const body={
    username:"LOMITA POLICE 研修管理",
    content:validRoleId
      ?"<@&"+roleId+"> 未承認のまま希望日時を超過した研修申請があります。"
      :"未承認のまま希望日時を超過した研修申請があります。",
    allowed_mentions:validRoleId?{parse:[],roles:[roleId]}:{parse:[]},
    embeds:[{
      title:"⏰ 研修申請 希望日時超過",
      description:
        "担当教官が決まらないまま、すべての希望日時を過ぎた申請を期限切れにしました。\n"+
        "研修生には再申請の案内を送信しています。\n\n"+
        "🔗 [管理画面を開く](https://lomita-police-training-reservation.rrwpvwmz8p.workers.dev/admin)",
      color:15105570,
      fields,
      timestamp:new Date().toISOString(),
      footer:{text:"LOMITA POLICE TRAINING"}
    }]
  };

  try{
    const r=await fetch(webhook,{
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify(body)
    });
    return {ok:r.ok,status:r.status};
  }catch(_){
    return {ok:false,status:0};
  }
}

async function sendPendingApprovalDiscordAnnouncement(env,rows){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
  if(!webhook || !rows?.length)return {ok:false,skipped:true};

  const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
  const validRoleId=/^\d{15,25}$/.test(roleId);

  const fields=rows.slice(0,10).map((r,i)=>({
    name:(i+1)+". "+String(r.training_title||"研修"),
    value:
      "研修生："+String(r.player_name||"研修生")+
      "\n第1希望："+[r.preferred_date,r.preferred_time].filter(Boolean).join(" ")+
      (r.preferred_date2?"\n第2希望："+[r.preferred_date2,r.preferred_time2].filter(Boolean).join(" "):"")+
      (r.preferred_date3?"\n第3希望："+[r.preferred_date3,r.preferred_time3].filter(Boolean).join(" "):""),
    inline:false
  }));

  const body={
    username:"LOMITA POLICE 研修管理",
    content:validRoleId
      ?"<@&"+roleId+"> 承認待ちの研修申請があります。担当教官がまだ決まっていません。"
      :"承認待ちの研修申請があります。担当教官がまだ決まっていません。",
    allowed_mentions:validRoleId?{parse:[],roles:[roleId]}:{parse:[]},
    embeds:[{
      title:"⚠️ 研修申請 承認待ち",
      description:
        "まだ担当教官が決まっていない申請があります。\n管理画面から確認・承認をお願いします。\n\n"+
        "🔗 [管理画面を開く](https://lomita-police-training-reservation.rrwpvwmz8p.workers.dev/admin)",
      color:13610549,
      fields,
      timestamp:new Date().toISOString(),
      footer:{text:"LOMITA POLICE TRAINING"}
    }]
  };

  try{
    const r=await fetch(webhook,{
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify(body)
    });
    return {ok:r.ok,status:r.status};
  }catch(_){
    return {ok:false,status:0};
  }
}

async function sendTrainingApplicationDiscordNotification(env,payload){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
  if(!webhook)return {ok:false,skipped:true};

  const fields=[
    {name:"研修",value:String(payload.training_title||"研修"),inline:false},
    {name:"研修生",value:String(payload.player_name||"研修生"),inline:true},
    {name:"第1希望",value:[payload.preferred_date||"",payload.preferred_time||""].filter(Boolean).join(" ")||"未入力",inline:false}
  ];
  if(payload.preferred_date2||payload.preferred_time2){
    fields.push({name:"第2希望",value:[payload.preferred_date2||"",payload.preferred_time2||""].filter(Boolean).join(" "),inline:false});
  }
  if(payload.preferred_date3||payload.preferred_time3){
    fields.push({name:"第3希望",value:[payload.preferred_date3||"",payload.preferred_time3||""].filter(Boolean).join(" "),inline:false});
  }
  if(payload.note)fields.push({name:"備考",value:String(payload.note).slice(0,1000),inline:false});

  const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
  const validRoleId=/^\d{15,25}$/.test(roleId);
  const body={
    username:"LOMITA POLICE 研修管理",
    content:validRoleId?("<@&"+roleId+"> 新しい研修申請が届きました。"):"",
    allowed_mentions:validRoleId?{parse:[],roles:[roleId]}:{parse:[]},
    embeds:[{
      title:"📘 新しい研修申請",
      description:(validRoleId?"学科講師の確認をお願いします。":"研修申請が届きました。")+
        "\n\n🔗 [管理画面を開く](https://lomita-police-training-reservation.rrwpvwmz8p.workers.dev/admin)",
      color:13610549,
      fields,
      timestamp:new Date().toISOString(),
      footer:{text:"LOMITA POLICE TRAINING"}
    }]
  };

  try{
    const r=await fetch(webhook,{
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify(body)
    });
    return {ok:r.ok,status:r.status};
  }catch(_){
    return {ok:false,status:0};
  }
}

async function getTraineeSession(request,env){
  await ensureTraineeProfiles(env);
  const cookie=request.headers.get("cookie")||"";
  const m=cookie.match(/(?:^|;\s*)lomita_trainee=([^;]+)/);
  if(!m)return null;
  const [idRaw,expiresRaw,sig]=decodeURIComponent(m[1]).split(".");
  const id=Number(idRaw),expires=Number(expiresRaw);
  if(!id||!expires||expires<Date.now()||!sig)return null;
  const secret=env.TRAINEE_SESSION_SECRET||env.ADMIN_PASSWORD||"lomita-trainee-session";
  const expected=await traineeSessionSignature(secret,idRaw,expiresRaw);
  if(sig!==expected)return null;
  return await env.DB.prepare("SELECT id,player_name,login_name,discord_id,affiliation,rank FROM trainee_profiles WHERE id=? AND COALESCE(retired_at,'')='' AND COALESCE(session_revoked_at,0) < ?").bind(id,expires-12*60*60*1000).first();
}

async function ensureReservationInstructor(env) {
  const info = await env.DB.prepare("PRAGMA table_info(reservations)").all();
  const cols = (info.results || []).map(x => String(x.name || "").toLowerCase());
  if (!cols.includes("assigned_instructor")) {
    await env.DB.prepare("ALTER TABLE reservations ADD COLUMN assigned_instructor TEXT DEFAULT ''").run();
  }
}

async function ensureReservationPreferredSchedule(env) {
  const info = await env.DB.prepare("PRAGMA table_info(reservations)").all();
  const cols = (info.results || []).map(x => String(x.name || "").toLowerCase());
  if (!cols.includes("preferred_date")) {
    await env.DB.prepare("ALTER TABLE reservations ADD COLUMN preferred_date TEXT DEFAULT ''").run();
  }
  if (!cols.includes("preferred_time")) {
    await env.DB.prepare("ALTER TABLE reservations ADD COLUMN preferred_time TEXT DEFAULT ''").run();
  }
  if (!cols.includes("preferred_date2")) await env.DB.prepare("ALTER TABLE reservations ADD COLUMN preferred_date2 TEXT DEFAULT ''").run();
  if (!cols.includes("preferred_time2")) await env.DB.prepare("ALTER TABLE reservations ADD COLUMN preferred_time2 TEXT DEFAULT ''").run();
  if (!cols.includes("preferred_date3")) await env.DB.prepare("ALTER TABLE reservations ADD COLUMN preferred_date3 TEXT DEFAULT ''").run();
  if (!cols.includes("preferred_time3")) await env.DB.prepare("ALTER TABLE reservations ADD COLUMN preferred_time3 TEXT DEFAULT ''").run();
  if (!cols.includes("confirmed_date")) await env.DB.prepare("ALTER TABLE reservations ADD COLUMN confirmed_date TEXT DEFAULT ''").run();
  if (!cols.includes("confirmed_time")) await env.DB.prepare("ALTER TABLE reservations ADD COLUMN confirmed_time TEXT DEFAULT ''").run();
  if (!cols.includes("confirmed_preference")) await env.DB.prepare("ALTER TABLE reservations ADD COLUMN confirmed_preference INTEGER DEFAULT 0").run();
}

async function ensureInstructors(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS instructors (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE COLLATE NOCASE,
      instructor_rank TEXT NOT NULL DEFAULT '教官',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();
  const info=await env.DB.prepare("PRAGMA table_info(instructors)").all();
  const cols=(info.results||[]).map(x=>String(x.name||"").toLowerCase());
  if(!cols.includes("instructor_rank")){
    try{await env.DB.prepare("ALTER TABLE instructors ADD COLUMN instructor_rank TEXT NOT NULL DEFAULT '教官'").run();}catch(_){}
  }
  try{await env.DB.prepare("UPDATE instructors SET instructor_rank='教官' WHERE instructor_rank IS NULL OR TRIM(instructor_rank)=''").run();}catch(_){}
}


const INSTRUCTOR_RANK_ORDER=["研修補佐","教官","上級教官","主任教官","統括教官"];
function normalizeInstructorRankServer(v){
  const s=String(v||"").trim();
  return INSTRUCTOR_RANK_ORDER.includes(s)?s:"教官";
}
function instructorRankLevelServer(v){
  const i=INSTRUCTOR_RANK_ORDER.indexOf(normalizeInstructorRankServer(v));
  return i<0?1:i;
}
async function ensureTrainingRankRequirements(env){
  const info=await env.DB.prepare("PRAGMA table_info(trainings)").all();
  const cols=(info.results||[]).map(x=>String(x.name||"").toLowerCase());
  if(!cols.includes("min_instructor_rank")){
    try{await env.DB.prepare("ALTER TABLE trainings ADD COLUMN min_instructor_rank TEXT NOT NULL DEFAULT '教官'").run();}catch(_){}
  }
  try{await env.DB.prepare("UPDATE trainings SET min_instructor_rank='教官' WHERE min_instructor_rank IS NULL OR TRIM(min_instructor_rank)=''").run();}catch(_){}
}

async function ensureInstructorAvailability(env){
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS instructor_availability(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      instructor_name TEXT NOT NULL,
      available_date TEXT NOT NULL,
      start_time TEXT NOT NULL,
      end_time TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(instructor_name,available_date,start_time,end_time)
    )
  `).run();
}


async function ensureInstructorDayStatus(env){
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS instructor_day_status(
      instructor_name TEXT NOT NULL,
      target_date TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'off',
      note TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(instructor_name,target_date)
    )
  `).run();
}

async function ensureAvailabilityReminderLog(env){
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS availability_reminder_log(
      reminder_date TEXT NOT NULL,
      target_date TEXT NOT NULL,
      sent_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(reminder_date,target_date)
    )
  `).run();
}

function jstYmdOffset(days=0){
  const now=new Date(Date.now()+9*60*60*1000+Number(days||0)*86400000);
  return [
    now.getUTCFullYear(),
    String(now.getUTCMonth()+1).padStart(2,"0"),
    String(now.getUTCDate()).padStart(2,"0")
  ].join("-");
}


function hhmmToMinutes(value){
  const m=String(value||"").match(/^(\d{2}):(\d{2})$/);
  if(!m)return null;
  const hh=Number(m[1]),mm=Number(m[2]);
  if(hh===24 && mm===0)return 1440;
  if(hh<0||hh>23||mm<0||mm>59)return null;
  return hh*60+mm;
}
function minutesToHhmm(total){
  const n=Math.max(0,Math.min(1440,Number(total)||0));
  if(n===1440)return "24:00";
  return String(Math.floor(n/60)).padStart(2,"0")+":"+String(n%60).padStart(2,"0");
}

async function getAvailableInstructorsForDateTime(env,targetDate,targetTime,minInstructorRank="研修補佐"){
  await ensureInstructorDiscord(env);
  await ensureInstructorAvailability(env);
  await ensureInstructorDayStatus(env);
  await ensureInstructors(env);

  const requiredLevel=instructorRankLevelServer(minInstructorRank);

  const offQ=await env.DB.prepare(`
    SELECT instructor_name
    FROM instructor_day_status
    WHERE target_date=? AND status='off'
  `).bind(targetDate).all();

  const offNames=new Set(
    (offQ.results||[])
      .map(x=>String(x.instructor_name||"").trim().toLowerCase())
      .filter(Boolean)
  );

  const q=await env.DB.prepare(`
    SELECT ia.instructor_name,ia.start_time,ia.end_time,
           COALESCE(i.instructor_rank,'教官') AS instructor_rank
    FROM instructor_availability ia
    JOIN instructors i
      ON lower(trim(i.name))=lower(trim(ia.instructor_name)) AND i.discord_user_id IS NOT NULL
    WHERE ia.available_date=?
    ORDER BY ia.instructor_name COLLATE NOCASE,ia.start_time
  `).bind(targetDate).all();

  const t=hhmmToMinutes(targetTime);
  if(t===null)return [];

  const names=new Set();

  for(const row of (q.results||[])){
    const name=String(row.instructor_name||"").trim();
    if(!name || offNames.has(name.toLowerCase()))continue;
    if(instructorRankLevelServer(row.instructor_rank)<requiredLevel)continue;

    const start=hhmmToMinutes(row.start_time);
    const end=hhmmToMinutes(row.end_time);
    if(start===null||end===null||end<=start)continue;

    const duration=end-start;
    if(duration<=30){
      if(t===start)names.add(name);
      continue;
    }
    if(t>=start && t<end)names.add(name);
  }

  return [...names].sort((a,b)=>a.localeCompare(b,'ja'));
}


async function announceOutsideAvailabilityRequest(env,{reservation_id,training_title,player_name,date,time,note=""}){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
  if(!webhook)return {ok:false,skipped:true};

  const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
  const validRole=/^\d{15,25}$/.test(roleId);

  const lines=[
    validRole?`<@&${roleId}> ⚠️ **事前登録外の時間で研修申請が入りました**`:"⚠️ **事前登録外の時間で研修申請が入りました**",
    "",
    `**研修：** ${training_title||"研修"}`,
    `**研修生：** ${player_name||"研修生"}`,
    `**希望日時：** ${date||""} ${time||""}`,
    note?`**備考：** ${note}`:"",
    "",
    "この時間は教官の空き時間として事前登録されていません。",
    "対応可能な教官がいる場合は、管理画面から担当を決めてください。",
    `予約ID：${reservation_id}`
  ].filter(Boolean);

  const r=await fetch(webhook,{
    method:"POST",
    headers:{"content-type":"application/json"},
    body:JSON.stringify({
      content:lines.join("\n"),
      allowed_mentions:validRole?{parse:[],roles:[roleId]}:{parse:[]}
    })
  });
  return {ok:r.ok,status:r.status};
}

async function announceInstructorAcceptanceRequest(env,{reservation_id,training_title,player_name,date,time,candidates=[]}){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
  if(!webhook || !candidates.length)return {ok:false,skipped:true};

  const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
  const validRole=/^\d{15,25}$/.test(roleId);

  const lines=[
    validRole?`<@&${roleId}> 📣 **研修担当の受理をお願いします**`:"📣 **研修担当の受理をお願いします**",
    "",
    `**研修：** ${training_title||"研修"}`,
    `**研修生：** ${player_name||"研修生"}`,
    `**希望日時：** ${date||""} ${time||""}`,
    "",
    "**対応可能な教官**",
    ...candidates.map(name=>`・${name}`),
    "",
    "該当する教官の方は、管理画面からこの申請を受理してください。",
    `予約ID：${reservation_id}`
  ];

  const r=await fetch(webhook,{
    method:"POST",
    headers:{"content-type":"application/json"},
    body:JSON.stringify({
      content:lines.join("\n"),
      allowed_mentions:validRole?{parse:[],roles:[roleId]}:{parse:[]}
    })
  });

  return {ok:r.ok,status:r.status};
}

async function getPublicAvailabilityOptions(env,targetDate){
  await ensureInstructorAvailability(env);
  await ensureInstructorDayStatus(env);

  const availabilityQ=await env.DB.prepare(`
    SELECT id,instructor_name,available_date,start_time,end_time
    FROM instructor_availability
    WHERE available_date=?
    ORDER BY start_time,instructor_name COLLATE NOCASE
  `).bind(targetDate).all();

  const offQ=await env.DB.prepare(`
    SELECT instructor_name
    FROM instructor_day_status
    WHERE target_date=? AND status='off'
  `).bind(targetDate).all();

  const offNames=new Set(
    (offQ.results||[])
      .map(x=>String(x.instructor_name||"").trim().toLowerCase())
      .filter(Boolean)
  );

  const options=new Set();
  for(const row of (availabilityQ.results||[])){
    const instructor=String(row.instructor_name||"").trim().toLowerCase();
    if(!instructor || offNames.has(instructor))continue;

    const start=hhmmToMinutes(row.start_time);
    const end=hhmmToMinutes(row.end_time);
    if(start===null || end===null || end<=start)continue;

    const duration=end-start;
    if(duration<=30){
      if(start<1440)options.add(minutesToHhmm(start));
      continue;
    }
    for(let t=start;t<end;t+=15){
      if(t<1440)options.add(minutesToHhmm(t));
    }
  }
  return [...options].sort();
}

async function getMissingAvailabilityInstructors(env,targetDate){
  await ensureInstructorDiscord(env);
  await ensureInstructorAvailability(env);
  await ensureInstructorDayStatus(env);

  const instructorsQ=await env.DB.prepare(
    "SELECT name FROM instructors WHERE discord_user_id IS NOT NULL ORDER BY name COLLATE NOCASE"
  ).all();
  const availabilityQ=await env.DB.prepare(
    "SELECT DISTINCT instructor_name FROM instructor_availability WHERE available_date=?"
  ).bind(targetDate).all();
  const offQ=await env.DB.prepare(
    "SELECT instructor_name FROM instructor_day_status WHERE target_date=? AND status='off'"
  ).bind(targetDate).all();

  const registered=new Set(
    (availabilityQ.results||[])
      .map(x=>String(x.instructor_name||"").trim().toLowerCase())
      .filter(Boolean)
  );
  const offNames=new Set(
    (offQ.results||[])
      .map(x=>String(x.instructor_name||"").trim().toLowerCase())
      .filter(Boolean)
  );

  return (instructorsQ.results||[])
    .map(x=>String(x.name||"").trim())
    .filter(Boolean)
    .filter(name=>{
      const key=name.toLowerCase();
      return !registered.has(key) && !offNames.has(key);
    });
}

async function sendMissingAvailabilityReminder(env,targetDate,{automatic=false}={}){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
  if(!webhook)return {ok:false,skipped:true,reason:"webhook_not_configured",target_date:targetDate};

  const missing=await getMissingAvailabilityInstructors(env,targetDate);
  if(!missing.length){
    return {ok:true,skipped:true,reason:"no_missing",target_date:targetDate,missing:[]};
  }

  const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
  const mention=roleId?`<@&${roleId}> `:"";
  const modeText=automatic?"自動確認":"管理者からの確認";
  const lines=[
    mention+"📅 **教官 空き時間登録のお願い**",
    "",
    `**対象日：${targetDate}**`,
    `**確認：${modeText}**`,
    "",
    "以下の教官は、対象日の「空き時間」または「休み／対応不可」がまだ登録されていません。",
    ...missing.map(name=>`・${name}`),
    "",
    "対応可能な時間が分かる場合は、研修管理システムの「空き時間を登録」から登録をお願いします。",
    "対応できない日は「休み／対応不可」を登録してください。"
  ];

  const response=await fetch(webhook,{
    method:"POST",
    headers:{"content-type":"application/json"},
    body:JSON.stringify({
      content:lines.join("\n"),
      allowed_mentions:roleId?{roles:[roleId]}:{parse:[]}
    })
  });

  return {
    ok:response.ok,
    status:response.status,
    target_date:targetDate,
    missing
  };
}

async function runDailyAvailabilityReminder(env){
  const nowJst=new Date(Date.now()+9*60*60*1000);
  if(nowJst.getUTCHours()!==18)return {ok:true,skipped:true,reason:"not_18_jst"};

  await ensureAvailabilityReminderLog(env);
  const reminderDate=jstYmdOffset(0);
  const targetDate=jstYmdOffset(1);

  const already=await env.DB.prepare(
    "SELECT 1 AS ok FROM availability_reminder_log WHERE reminder_date=? AND target_date=?"
  ).bind(reminderDate,targetDate).first();
  if(already)return {ok:true,skipped:true,reason:"already_sent",target_date:targetDate};

  const result=await sendMissingAvailabilityReminder(env,targetDate,{automatic:true});
  if(result.ok){
    await env.DB.prepare(
      "INSERT OR IGNORE INTO availability_reminder_log(reminder_date,target_date,sent_at) VALUES(?,?,?)"
    ).bind(reminderDate,targetDate,new Date().toISOString()).run();
  }
  return result;
}

function isValidQuarterHourTime(v){
  return /^(?:[01]\d|2[0-3]):(?:00|15|30|45)$/.test(String(v||""));
}


async function ensureTrainingCycleResetTables(env){
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS training_cycle_resets(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      profile_id INTEGER NOT NULL DEFAULT 0,
      discord_id TEXT NOT NULL DEFAULT '',
      player_name TEXT NOT NULL DEFAULT '',
      cycle_started_at TEXT NOT NULL DEFAULT '',
      deadline_date TEXT NOT NULL DEFAULT '',
      reset_at TEXT NOT NULL DEFAULT '',
      reservation_count INTEGER NOT NULL DEFAULT 0,
      reason TEXT NOT NULL DEFAULT '',
      UNIQUE(discord_id,cycle_started_at)
    )
  `).run();

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS training_cycle_reset_items(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      reset_id INTEGER NOT NULL DEFAULT 0,
      reservation_id INTEGER NOT NULL DEFAULT 0,
      training_id INTEGER NOT NULL DEFAULT 0,
      training_title TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT '',
      assigned_instructor TEXT NOT NULL DEFAULT '',
      preferred_date TEXT NOT NULL DEFAULT '',
      preferred_time TEXT NOT NULL DEFAULT '',
      confirmed_date TEXT NOT NULL DEFAULT '',
      confirmed_time TEXT NOT NULL DEFAULT '',
      completed_at TEXT NOT NULL DEFAULT '',
      note TEXT NOT NULL DEFAULT '',
      archived_at TEXT NOT NULL DEFAULT ''
    )
  `).run();
}

function jstTodayYmd(){
  const j=new Date(Date.now()+9*60*60*1000);
  return [
    j.getUTCFullYear(),
    String(j.getUTCMonth()+1).padStart(2,"0"),
    String(j.getUTCDate()).padStart(2,"0")
  ].join("-");
}

function addCalendarDaysYmd(ymd,days){
  const m=String(ymd||"").match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if(!m)return "";
  const d=new Date(Date.UTC(Number(m[1]),Number(m[2])-1,Number(m[3])));
  d.setUTCDate(d.getUTCDate()+Number(days||0));
  return [
    d.getUTCFullYear(),
    String(d.getUTCMonth()+1).padStart(2,"0"),
    String(d.getUTCDate()).padStart(2,"0")
  ].join("-");
}

function calendarDaysBetweenYmd(fromYmd,toYmd){
  const a=String(fromYmd||"").match(/^(\d{4})-(\d{2})-(\d{2})$/);
  const b=String(toYmd||"").match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if(!a||!b)return null;
  const ams=Date.UTC(Number(a[1]),Number(a[2])-1,Number(a[3]));
  const bms=Date.UTC(Number(b[1]),Number(b[2])-1,Number(b[3]));
  return Math.round((bms-ams)/86400000);
}

async function getTraineeCycleInfo(env,profile){
  await ensureTrainingPrograms(env);
  await ensureTrainingCycleResetTables(env);

  const key=String(profile?.discord_id||profile?.login_name||profile?.player_name||"").trim();
  if(!key){
    return {started:false,all_completed:false,start_date:"",deadline_date:"",days_remaining:null};
  }

  const totalRow=await env.DB.prepare(
    "SELECT COUNT(*) c FROM training_programs WHERE COALESCE(active,1)=1 AND training_id IS NOT NULL"
  ).first();
  const total=Number(totalRow?.c||0);

  const completedRow=await env.DB.prepare(`
    SELECT COUNT(DISTINCT r.training_id) c
    FROM reservations r
    JOIN training_programs p ON p.training_id=r.training_id
    WHERE COALESCE(p.active,1)=1
      AND r.status='completed'
      AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
  `).bind(key).first();

  const completed=Number(completedRow?.c||0);
  const allCompleted=total>0 && completed>=total;
  if(allCompleted){
    return {
      started:true,
      all_completed:true,
      total,
      completed,
      start_date:"",
      deadline_date:"",
      days_remaining:null
    };
  }

  const today=jstTodayYmd();
  const orientation=await getOrientationTraining(env);

  let orientationDate="";
  if(orientation?.training_id){
    const orientationRow=await env.DB.prepare(`
      SELECT substr(COALESCE(NULLIF(completed_at,''),confirmed_date),1,10) d
      FROM reservations
      WHERE training_id=?
        AND status='completed'
        AND lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
        AND trim(COALESCE(NULLIF(completed_at,''),confirmed_date,''))<>''
      ORDER BY COALESCE(NULLIF(completed_at,''),confirmed_date) ASC,id ASC
      LIMIT 1
    `).bind(Number(orientation.training_id),key).first();
    const d=String(orientationRow?.d||"");
    if(/^\d{4}-\d{2}-\d{2}$/.test(d) && d<=today)orientationDate=d;
  }

  // 実際に存在する全修了記録のうち、未来日を除いた最古の日付も取得する。
  const firstCompletedRow=await env.DB.prepare(`
    SELECT substr(COALESCE(NULLIF(completed_at,''),confirmed_date),1,10) d
    FROM reservations
    WHERE status='completed'
      AND lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
      AND trim(COALESCE(NULLIF(completed_at,''),confirmed_date,''))<>''
      AND substr(COALESCE(NULLIF(completed_at,''),confirmed_date),1,10)<=?
    ORDER BY substr(COALESCE(NULLIF(completed_at,''),confirmed_date),1,10) ASC,id ASC
    LIMIT 1
  `).bind(key,today).first();

  const firstCompletedDate=String(firstCompletedRow?.d||"");
  const candidates=[orientationDate,firstCompletedDate]
    .filter(d=>/^\d{4}-\d{2}-\d{2}$/.test(d) && d<=today)
    .sort();

  // オリエンテーションの日付が誤って未来日でも、実績上の最古の有効修了日を優先する。
  const startDate=candidates[0]||"";
  if(!startDate.match(/^\d{4}-\d{2}-\d{2}$/)){
    return {
      started:false,
      all_completed:false,
      total,
      completed,
      start_date:"",
      deadline_date:"",
      days_remaining:null
    };
  }

  let extensionDays=0;
  try{
    const ext=await env.DB.prepare(`
      SELECT COALESCE(training_deadline_extension_days,0) AS days,
             COALESCE(training_deadline_extension_cycle,'') AS cycle
      FROM trainee_profiles WHERE id=?
    `).bind(Number(profile?.id||0)).first();
    if(String(ext?.cycle||'')===startDate){
      extensionDays=Math.max(0,Number(ext?.days||0));
    }
  }catch(_){}

  const baseDeadlineDate=addCalendarDaysYmd(startDate,30);
  const deadlineDate=addCalendarDaysYmd(startDate,30+extensionDays);
  const daysRemaining=calendarDaysBetweenYmd(today,deadlineDate);

  return {
    started:true,
    all_completed:false,
    total,
    completed,
    start_date:startDate,
    base_deadline_date:baseDeadlineDate,
    deadline_date:deadlineDate,
    extension_days:extensionDays,
    days_remaining:daysRemaining,
    expired:today>deadlineDate
  };
}

// Deadline notifications use the existing training channel, not the update channel.
async function queueTrainingDeadlineNotice(env,profile,info,stage){
  if(!info.started || info.all_completed || !info.deadline_date)return;
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS training_deadline_notices(
    profile_id INTEGER NOT NULL, cycle_date TEXT NOT NULL, deadline_date TEXT NOT NULL,
    stage INTEGER NOT NULL, player_name TEXT NOT NULL, completed INTEGER NOT NULL,
    total INTEGER NOT NULL, sent_at TEXT, PRIMARY KEY(profile_id,cycle_date,deadline_date,stage)
  )`).run();
  await env.DB.prepare(`INSERT OR IGNORE INTO training_deadline_notices
    (profile_id,cycle_date,deadline_date,stage,player_name,completed,total) VALUES(?,?,?,?,?,?,?)`)
    .bind(Number(profile.id),info.start_date,info.deadline_date,stage,String(profile.player_name||'研修生'),Number(info.completed||0),Number(info.total||0)).run();
}
async function runTrainingDeadlineNotices(env){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||'').trim();
  if(!webhook)return;
  await ensureTraineeProfiles(env);
  const hour=new Date(Date.now()+9*3600000).getUTCHours();
  const profiles=(await env.DB.prepare("SELECT id,player_name,login_name,discord_id FROM trainee_profiles WHERE COALESCE(retired_at,'')='' ORDER BY id").all()).results||[];
  for(const p of profiles){
    try{
      const c=await getTraineeCycleInfo(env,p);
      if(!c.started||c.all_completed||c.days_remaining==null)continue;
      const d=Number(c.days_remaining);
      if(d<=0 || (hour>=9 && [7,3,1].includes(d)))await queueTrainingDeadlineNotice(env,p,c,d<=0?0:d);
    }catch(e){console.error('deadline notice queue failed',p.id,e);}
  }
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS training_deadline_notices(
    profile_id INTEGER NOT NULL, cycle_date TEXT NOT NULL, deadline_date TEXT NOT NULL,
    stage INTEGER NOT NULL, player_name TEXT NOT NULL, completed INTEGER NOT NULL,
    total INTEGER NOT NULL, sent_at TEXT, PRIMARY KEY(profile_id,cycle_date,deadline_date,stage)
  )`).run();
  const pending=(await env.DB.prepare('SELECT * FROM training_deadline_notices WHERE sent_at IS NULL ORDER BY stage,deadline_date LIMIT 30').all()).results||[];
  for(const n of pending){
    try{
      const p=profiles.find(p=>Number(p.id)===Number(n.profile_id));
      const c=p?await getTraineeCycleInfo(env,p):null;
      const valid=c&&c.started&&!c.all_completed&&c.start_date===n.cycle_date&&c.deadline_date===n.deadline_date&&(n.stage===0?c.days_remaining<=0:c.days_remaining===n.stage);
      // An already archived expired cycle still needs its final notice.
      const archived=n.stage===0&&p&&!valid&&await env.DB.prepare('SELECT id FROM training_cycle_resets WHERE profile_id=? AND cycle_started_at=? AND deadline_date=? LIMIT 1').bind(n.profile_id,n.cycle_date,n.deadline_date).first();
      const mark=async(value)=>env.DB.prepare('UPDATE training_deadline_notices SET sent_at=? WHERE profile_id=? AND cycle_date=? AND deadline_date=? AND stage=?').bind(value,n.profile_id,n.cycle_date,n.deadline_date,n.stage).run();
      if(!valid&&!archived){await mark('cancelled');continue;}
      const role=String(env.DISCORD_TRAINING_ROLE_ID||'').trim(), mention=/^\d{15,25}$/.test(role);
      const completed=valid?c.completed:n.completed,total=valid?c.total:n.total;
      const body={username:'LOMITA POLICE 研修管理',content:mention?'<@&'+role+'>':undefined,allowed_mentions:{parse:[],roles:mention?[role]:[]},embeds:[{title:n.stage===0?'🚨 研修期限到達通知':'⚠️ 研修期限接近通知',color:n.stage===0?15158332:16705372,fields:[{name:'研修生',value:String(n.player_name).slice(0,200)},{name:'研修進捗',value:completed+' / '+total+'（'+(total?Math.round(completed/total*100):0)+'%）'},{name:'研修期限',value:n.deadline_date},{name:'残り日数',value:n.stage===0?'0日（期限到達）':n.stage+'日'}],description:n.stage===0?(archived||c.days_remaining<0?'研修期限を超過しました。対応をご確認ください。':'本日が研修期限の最終日です。対応をご確認ください。'):'担当教官は受講状況の確認をお願いします。',footer:{text:'LOMITA POLICE TRAINING'}}]};
      const r=await fetch(webhook,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
      if(r.ok)await mark(new Date().toISOString());else if(r.status===429)break;
    }catch(e){console.error('deadline notice delivery failed',n.profile_id,e);}
  }
}

async function ensureHandoff320(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS handoff320(id INTEGER PRIMARY KEY AUTOINCREMENT,profile_id INTEGER NOT NULL,actor TEXT NOT NULL,at TEXT NOT NULL,training TEXT NOT NULL DEFAULT '',level TEXT NOT NULL,memo TEXT NOT NULL,important INTEGER NOT NULL DEFAULT 0,resolved_at TEXT,resolved_by TEXT)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS handoff_reads320(handoff_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,actor TEXT NOT NULL,at TEXT NOT NULL,PRIMARY KEY(handoff_id,actor_id))").run();
}
function handoffValues(b){return [String(b.level||'').slice(0,40),String(b.memo||'').trim().slice(0,5000),b.important===true?1:0];}
async function ensureHandoff3171(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS handoff_history3171(id INTEGER PRIMARY KEY AUTOINCREMENT,profile_id INTEGER NOT NULL,actor TEXT NOT NULL,at TEXT NOT NULL,memo TEXT NOT NULL)").run();
}
async function runStalledTraining3171(env){
 const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||'').trim();
 if(!webhook||new Date(Date.now()+9*3600000).getUTCHours()<9)return;
 await ensureTraineeProfiles(env);
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS stalled_notice3171(profile_id INTEGER NOT NULL,cycle TEXT NOT NULL,last_day TEXT NOT NULL,stage INTEGER NOT NULL,sent_at TEXT NOT NULL,PRIMARY KEY(profile_id,cycle,last_day,stage))").run();
 const profiles=(await env.DB.prepare("SELECT id,player_name,login_name,discord_id FROM trainee_profiles WHERE COALESCE(retired_at,'')=''").all()).results||[];
 const today=jstTodayYmd();
 for(const p of profiles){try{
 const c=await getTraineeCycleInfo(env,p);if(!c.started||c.all_completed||c.days_remaining<=0)continue;
 const key=String(p.discord_id||p.login_name||p.player_name||'').trim();if(!key)continue;
 const last=await env.DB.prepare("SELECT MAX(substr(COALESCE(NULLIF(completed_at,''),confirmed_date),1,10)) AS d FROM reservations WHERE lower(trim(discord_id))=lower(trim(?)) AND status IN ('completed','retake') AND substr(COALESCE(NULLIF(completed_at,''),confirmed_date),1,10) BETWEEN ? AND ?").bind(key,c.start_date,today).first();
 const day=last?.d||c.start_date,days=calendarDaysBetweenYmd(day,today),stage=Math.floor(days/7);if(stage<1)continue;
 if(await env.DB.prepare('SELECT 1 FROM stalled_notice3171 WHERE profile_id=? AND cycle=? AND last_day=? AND stage=?').bind(p.id,c.start_date,day,stage).first())continue;
 const role=String(env.DISCORD_TRAINING_ROLE_ID||'').trim(),mention=/^[0-9]{15,25}$/.test(role);
 const body={username:'LOMITA POLICE 研修管理',content:mention?'<@&'+role+'>':undefined,allowed_mentions:{parse:[],roles:mention?[role]:[]},embeds:[{title:'⚠️ 研修停滞者通知',color:16705372,description:'受講状況の確認をお願いします。',fields:[{name:'研修生',value:String(p.player_name||'研修生').slice(0,200)},{name:'最終受講日',value:day},{name:'未受講期間',value:days+'日'},{name:'研修進捗',value:c.completed+' / '+c.total}]}]};
 const r=await fetch(webhook,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});if(r.status===429)break;if(r.ok)await env.DB.prepare('INSERT OR IGNORE INTO stalled_notice3171 VALUES(?,?,?,?,?)').bind(p.id,c.start_date,day,stage,new Date().toISOString()).run();
 }catch(e){console.error('stalled notice failed',p.id,String(e));}}
}

async function resetOneExpiredTrainingCycle(env,profile){
  const info=await getTraineeCycleInfo(env,profile);
  if(!info.started || info.all_completed || !info.expired)return {reset:false,info};

  const key=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();
  const now=new Date().toISOString();

  const existing=await env.DB.prepare(`
    SELECT id
    FROM training_cycle_resets
    WHERE lower(trim(discord_id))=lower(trim(?))
      AND cycle_started_at=?
    LIMIT 1
  `).bind(key,info.start_date).first();

  if(existing){
    return {reset:false,already_reset:true,info};
  }

  const reservations=await env.DB.prepare(`
    SELECT r.id,r.training_id,COALESCE(t.title,'研修') training_title,
           r.status,COALESCE(r.assigned_instructor,'') assigned_instructor,
           COALESCE(r.preferred_date,'') preferred_date,
           COALESCE(r.preferred_time,'') preferred_time,
           COALESCE(r.confirmed_date,'') confirmed_date,
           COALESCE(r.confirmed_time,'') confirmed_time,
           COALESCE(r.completed_at,'') completed_at,
           COALESCE(r.note,'') note
    FROM reservations r
    LEFT JOIN trainings t ON t.id=r.training_id
    WHERE lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
    ORDER BY r.id
  `).bind(key).all();

  const rows=Array.isArray(reservations?.results)?reservations.results:[];

  const inserted=await env.DB.prepare(`
    INSERT INTO training_cycle_resets(
      profile_id,discord_id,player_name,cycle_started_at,deadline_date,
      reset_at,reservation_count,reason
    ) VALUES(?,?,?,?,?,?,?,?)
  `).bind(
    Number(profile.id||0),
    key,
    String(profile.player_name||""),
    info.start_date,
    info.deadline_date,
    now,
    rows.length,
    "研修開始から30日以内に全研修を修了できなかったため自動リセット"
  ).run();

  const resetId=Number(inserted?.meta?.last_row_id||0);
  try{await queueTrainingDeadlineNotice(env,profile,info,0);}catch(e){console.error("deadline queue before reset failed",e);}

  for(const r of rows){
    await env.DB.prepare(`
      INSERT INTO training_cycle_reset_items(
        reset_id,reservation_id,training_id,training_title,status,assigned_instructor,
        preferred_date,preferred_time,confirmed_date,confirmed_time,completed_at,note,archived_at
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
    `).bind(
      resetId,
      Number(r.id||0),
      Number(r.training_id||0),
      String(r.training_title||"研修"),
      String(r.status||""),
      String(r.assigned_instructor||""),
      String(r.preferred_date||""),
      String(r.preferred_time||""),
      String(r.confirmed_date||""),
      String(r.confirmed_time||""),
      String(r.completed_at||""),
      String(r.note||""),
      now
    ).run();
  }

  // 現在の受講サイクルだけを初期化。アンケート結果は履歴として保持する。
  await env.DB.prepare(`
    DELETE FROM reservations
    WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
  `).bind(key).run();

  await env.DB.prepare(`
    UPDATE trainee_profiles
    SET all_completed_at='',training_deadline_extension_days=0,training_deadline_extension_cycle='',updated_at=CURRENT_TIMESTAMP
    WHERE id=?
  `).bind(Number(profile.id||0)).run();

  return {reset:true,info,archived:rows.length};
}

async function resetExpiredTrainingCycles(env,onlyProfileId=0){
  await ensureTraineeProfiles(env);
  await ensureTrainingCycleResetTables(env);

  let rows=[];
  if(Number(onlyProfileId)>0){
    const p=await env.DB.prepare(`
      SELECT id,player_name,login_name,discord_id
      FROM trainee_profiles
      WHERE id=? AND COALESCE(retired_at,'')=''
      LIMIT 1
    `).bind(Number(onlyProfileId)).first();
    if(p)rows=[p];
  }else{
    const q=await env.DB.prepare(`
      SELECT id,player_name,login_name,discord_id
      FROM trainee_profiles
      WHERE COALESCE(retired_at,'')=''
      ORDER BY id
    `).all();
    rows=Array.isArray(q?.results)?q.results:[];
  }

  let resetCount=0;
  for(const p of rows){
    try{
      const result=await resetOneExpiredTrainingCycle(env,p);
      if(result?.reset)resetCount++;
    }catch(err){
      console.error("training cycle reset failed",Number(p?.id||0),err);
    }
  }
  return {checked:rows.length,reset:resetCount};
}

async function refreshTraineeFullCompletion(env,profileId){
  await ensureTraineeProfiles(env);
  await ensureTrainingPrograms(env);
  const p=await env.DB.prepare("SELECT id,player_name,login_name,discord_id,COALESCE(all_completed_at,'') AS all_completed_at FROM trainee_profiles WHERE id=?").bind(Number(profileId)).first();
  if(!p)return {completed:false,date:""};
  const key=String(p.discord_id||p.login_name||p.player_name||"").trim();
  const totalRow=await env.DB.prepare("SELECT COUNT(*) c FROM training_programs WHERE active=1 AND training_id IS NOT NULL").first();
  const total=Number(totalRow?.c||0);
  const completedRow=await env.DB.prepare("SELECT COUNT(DISTINCT training_id) c FROM reservations WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?)) AND status='completed'").bind(key).first();
  const completed=Number(completedRow?.c||0), done=total>0&&completed>=total;
  let date=String(p.all_completed_at||"");
  if(done&&!date){
    const last=await env.DB.prepare("SELECT COALESCE(NULLIF(completed_at,''),confirmed_date,'') d FROM reservations WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?)) AND status='completed' ORDER BY COALESCE(NULLIF(completed_at,''),confirmed_date,'') DESC,id DESC LIMIT 1").bind(key).first();
    date=String(last?.d||"");
    if(!date){const j=new Date(Date.now()+9*60*60*1000);date=[j.getUTCFullYear(),String(j.getUTCMonth()+1).padStart(2,'0'),String(j.getUTCDate()).padStart(2,'0')].join('-')}
    await env.DB.prepare("UPDATE trainee_profiles SET all_completed_at=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(date,Number(profileId)).run();
  }else if(!done&&date){
    date="";await env.DB.prepare("UPDATE trainee_profiles SET all_completed_at='',updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(Number(profileId)).run();
  }
  return {completed:done,date};
}
async function refreshTraineeFullCompletionByDiscord(env,key){
  await ensureTraineeProfiles(env);
  const p=await env.DB.prepare("SELECT id FROM trainee_profiles WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?)) OR lower(trim(COALESCE(login_name,'')))=lower(trim(?)) OR lower(trim(COALESCE(player_name,'')))=lower(trim(?)) LIMIT 1").bind(key,key,key).first();
  return p?await refreshTraineeFullCompletion(env,p.id):{completed:false,date:""};
}

function isViolationTestTitle(v){
  const s=String(v||"").trim();
  return s==="違反テスト" || (s.includes("違反") && s.includes("テスト"));
}

function isPatrolPracticalExamTitle(v){
  const s=String(v||"").trim();
  return s==="指名手配及び市内巡回の実技試験" || (s.includes("指名手配") && s.includes("市内巡回") && s.includes("実技") && s.includes("試験"));
}

function isFinalEmploymentExamTitle(v){
  const s=String(v||"").trim();
  return s.includes("本採用") && s.includes("試験");
}

function isOrientationTitle(v){
  return String(v||"").trim()==="オリエンテーション";
}

async function getOrientationTraining(env){
  await ensureTrainingPrograms(env);
  return await env.DB.prepare(`
    SELECT p.id AS program_id,p.training_id,COALESCE(t.title,p.name) AS title
    FROM training_programs p
    LEFT JOIN trainings t ON t.id=p.training_id
    WHERE COALESCE(p.active,1)=1
      AND p.training_id IS NOT NULL
      AND (
        trim(COALESCE(t.title,''))='オリエンテーション'
        OR trim(COALESCE(p.name,''))='オリエンテーション'
      )
    ORDER BY COALESCE(p.sort_order,0),p.id
    LIMIT 1
  `).first();
}

async function ensureTrainingSurveys(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS training_surveys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      reservation_id INTEGER NOT NULL UNIQUE,
      discord_id TEXT NOT NULL DEFAULT '',
      player_name TEXT NOT NULL DEFAULT '',
      training_id INTEGER NOT NULL DEFAULT 0,
      training_title TEXT NOT NULL DEFAULT '',
      assigned_instructor TEXT NOT NULL DEFAULT '',
      instructor_rating INTEGER NOT NULL DEFAULT 0,
      content_rating INTEGER NOT NULL DEFAULT 0,
      difficulty_rating INTEGER NOT NULL DEFAULT 0,
      satisfaction_rating INTEGER NOT NULL DEFAULT 0,
      comment TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT ''
    )
  `).run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS survey_questions (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1)").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS survey_seed322 (id INTEGER PRIMARY KEY)").run();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO survey_questions(label) SELECT ? WHERE NOT EXISTS(SELECT 1 FROM survey_seed322 WHERE id=1)").bind("質問しやすい雰囲気でしたか？"),
    env.DB.prepare("INSERT INTO survey_questions(label) SELECT ? WHERE NOT EXISTS(SELECT 1 FROM survey_seed322 WHERE id=1)").bind("教官の言葉遣いや態度は適切でしたか？"),
    env.DB.prepare("INSERT OR IGNORE INTO survey_seed322(id) VALUES(1)")
  ]);
  const cols=await env.DB.prepare("PRAGMA table_info(training_surveys)").all();
  if(!(cols.results||[]).some(c=>c.name==='extra_answers')){
    try{await env.DB.prepare("ALTER TABLE training_surveys ADD COLUMN extra_answers TEXT NOT NULL DEFAULT '[]'").run()}catch(e){const check=await env.DB.prepare("PRAGMA table_info(training_surveys)").all();if(!(check.results||[]).some(c=>c.name==='extra_answers'))throw e;}
  }

}

async function getBlockingSurveyForTrainee(env,discordId){
  await ensureTrainingSurveys(env);
  const did=String(discordId||"").trim();
  if(!did)return null;
  const row=await env.DB.prepare(`
    SELECT r.id AS reservation_id,
           COALESCE(t.title,'研修') AS training_title
    FROM reservations r
    LEFT JOIN trainings t ON t.id=r.training_id
    LEFT JOIN training_surveys s ON s.reservation_id=r.id
    WHERE r.status='completed'
      AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
      AND COALESCE(r.note,'')<>'途中参加による既修了認定'
      AND COALESCE(t.title,'')<>'オリエンテーション'
      AND s.id IS NULL
    ORDER BY COALESCE(r.completed_at,'' ) DESC,r.id DESC
    LIMIT 1
  `).bind(did).first();
  return row||null;
}

async function ensureTrainingPrograms(env) {
  await ensureTrainingRankRequirements(env);
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS training_programs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT DEFAULT '',
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS training_program_steps (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      program_id INTEGER NOT NULL,
      training_id INTEGER NOT NULL UNIQUE,
      step_order INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  // Old DBs do not have training_id. Add it safely.
  const pinfo = await env.DB.prepare("PRAGMA table_info(training_programs)").all();
  let pcols = (pinfo.results || []).map(x => String(x.name || "").toLowerCase());
  if (!pcols.includes("training_id")) {
    try {
      await env.DB.prepare("ALTER TABLE training_programs ADD COLUMN training_id INTEGER").run();
    } catch (e) {
      // Another request may have added it at the same time.
      const check = await env.DB.prepare("PRAGMA table_info(training_programs)").all();
      pcols = (check.results || []).map(x => String(x.name || "").toLowerCase());
      if (!pcols.includes("training_id")) throw e;
    }
  }

  // Existing programs become application-ready trainings automatically.
  const {results:orphans} = await env.DB.prepare(`
    SELECT p.id,p.name,p.description,p.training_id
    FROM training_programs p
    LEFT JOIN trainings t ON t.id=p.training_id
    WHERE p.training_id IS NULL OR t.id IS NULL
  `).all();

  for (const p of (orphans || [])) {
    // First reuse an existing training with the exact same title.
    // This prevents a program from appearing in the progress ledger
    // while being missing from the application sequence.
    let existing=await env.DB.prepare(`
      SELECT id FROM trainings
      WHERE lower(trim(title))=lower(trim(?))
      ORDER BY id ASC
      LIMIT 1
    `).bind(p.name).first();

    let tid=Number(existing?.id||0);

    if(!tid){
      const tr = await env.DB.prepare(`
        INSERT INTO trainings(title,description,training_date,start_time,capacity,instructor,location)
        VALUES(?,?,?,?,?,?,?)
      `).bind(
        p.name,
        p.description || "",
        "2099-12-31",
        "00:00",
        999,
        "",
        ""
      ).run();
      tid=Number(tr.meta?.last_row_id||0);
    }

    if(tid){
      // Also repair dangling IDs that point to a deleted/nonexistent training.
      await env.DB.prepare("UPDATE training_programs SET training_id=? WHERE id=?")
        .bind(tid,p.id).run();
    }
  }

  const sortInfo=await env.DB.prepare("PRAGMA table_info(training_programs)").all();
  const sortCols=(sortInfo.results||[]).map(x=>String(x.name||"").toLowerCase());
  if(!sortCols.includes("sort_order")){
    try{await env.DB.prepare("ALTER TABLE training_programs ADD COLUMN sort_order INTEGER DEFAULT 0").run()}catch(_){}
  }
  const {results:sortRows}=await env.DB.prepare("SELECT id,sort_order FROM training_programs ORDER BY id").all();
  let seq=1;
  for(const p of (sortRows||[])){
    if(!Number(p.sort_order))await env.DB.prepare("UPDATE training_programs SET sort_order=? WHERE id=?").bind(seq,p.id).run();
    seq++;
  }

}


function cookieValue(request,name){
  const cookie=request.headers.get("cookie")||"";
  const safe=name.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
  const m=cookie.match(new RegExp("(?:^|;\\s*)"+safe+"=([^;]+)"));
  return m?decodeURIComponent(m[1]):"";
}
function discordConfigured(env){
  return Boolean(env.DISCORD_CLIENT_ID && env.DISCORD_CLIENT_SECRET);
}
function discordRedirectUri(request){
  return new URL("/auth/discord/callback",request.url).toString();
}
async function discordExchangeCode(request,env,codeValue){
  const body=new URLSearchParams({
    client_id:env.DISCORD_CLIENT_ID,
    client_secret:env.DISCORD_CLIENT_SECRET,
    grant_type:"authorization_code",
    code:codeValue,
    redirect_uri:discordRedirectUri(request)
  });
  const r=await fetch("https://discord.com/api/oauth2/token",{
    method:"POST",
    headers:{"content-type":"application/x-www-form-urlencoded"},
    body
  });
  const d=await r.json().catch(()=>({}));
  if(!r.ok||!d.access_token)throw new Error(d.error_description||d.error||"Discord token exchange failed");
  return d.access_token;
}
async function discordCurrentUser(accessToken){
  const r=await fetch("https://discord.com/api/users/@me",{headers:{authorization:"Bearer "+accessToken}});
  const d=await r.json().catch(()=>({}));
  if(!r.ok||!d.id)throw new Error(d.message||"Discord user fetch failed");
  return d;
}

const html = (title, body, script = "") => new Response(`<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>${title}</title><style>
:root{
  --navy:#071b33;
  --navy2:#0d2948;
  --navy3:#123b66;
  --blue:#1659a7;
  --gold:#d7ad45;
  --gold2:#f0d98c;
  --bg:#e9eef4;
  --panel:#f7f9fc;
  --card:#ffffff;
  --text:#0b1726;
  --muted:#68778b;
  --line:#cfd8e3;
  --danger:#b42318;
  --ok:#147d43;
  --warn:#a15c00;
}
*{box-sizing:border-box}

html,
/* v2.02 compact trainee list */
#traineeList{
  display:grid;
  gap:5px;
}
.traineeCard{
  padding:7px 8px !important;
  border-radius:11px !important;
  margin:0 !important;
}
.traineeCompactHead{
  display:grid;
  grid-template-columns:34px minmax(0,1fr) auto;
  gap:7px;
  align-items:center;
}
.traineeCompactAvatar{
  width:34px;
  height:34px;
  border-radius:50%;
  display:flex;
  align-items:center;
  justify-content:center;
  background:#edf3fa;
  border:1px solid #cbd8e6;
  color:#1659a7;
  font-weight:1000;
  font-size:14px;
}
.traineeCompactName{
  font-size:12px;
  font-weight:1000;
  line-height:1.1;
  white-space:nowrap;
  overflow:hidden;
  text-overflow:ellipsis;
}
.traineeCompactId{
  font-size:7px;
  color:#7b8797;
  white-space:nowrap;
  overflow:hidden;
  text-overflow:ellipsis;
  margin-top:2px;
}
.traineeCompactProgress{
  text-align:right;
  font-size:10px;
  font-weight:1000;
  white-space:nowrap;
}
.traineeCompactSub{
  display:grid;
  grid-template-columns:minmax(0,1fr) auto;
  gap:6px;
  align-items:center;
  margin-top:4px;
}
.traineeCompactNext{
  font-size:8px;
  color:#5f6f82;
  white-space:nowrap;
  overflow:hidden;
  text-overflow:ellipsis;
}
.traineeCompactDeadline{
  font-size:8px;
  font-weight:1000;
  white-space:nowrap;
  color:#667487;
}
.traineeCompactDeadline.urgent{color:#9a6a00}
.traineeCompactDeadline.expired{color:#a7372d}
.traineeCompactDeadline.done{color:#2f7b4b}
.traineeCompactBar{
  height:4px !important;
  margin-top:4px !important;
}
.traineeCompactStatuses{
  display:flex;
  flex-wrap:wrap;
  gap:3px;
  margin-top:4px;
}
.traineeCompactStatuses span{
  font-size:7px;
  padding:2px 5px;
  border-radius:999px;
  background:#f3f6f9;
  color:#536274;
}
.traineeCompactDetails{
  margin-top:5px;
}
.traineeCompactDetails summary{
  min-height:28px !important;
  padding:5px 7px !important;
  border-radius:8px !important;
  font-size:8px !important;
  font-weight:900 !important;
}
.traineeCompactDetailsBody{
  padding-top:6px;
}
.traineeCompactDetailsBody .card,
.traineeCompactDetailsBody .transferStartBox{
  margin-top:5px !important;
  padding:7px !important;
}
.traineeCompactDetailsBody textarea{
  min-height:56px !important;
}
.traineeCompactDetailsBody .btn{
  min-height:30px !important;
  padding:5px 7px !important;
  font-size:8px !important;
}
.traineeCompactDetailsBody select,
.traineeCompactDetailsBody input{
  min-height:34px !important;
  height:34px !important;
  font-size:10px !important;
}
.traineeCompactDanger{
  margin-top:5px;
  text-align:right;
}
.traineeCompactDanger .btn{
  min-height:28px !important;
  padding:4px 7px !important;
  font-size:8px !important;
}
@media(max-width:560px){
  #traineeList{gap:4px}
  .traineeCard{padding:6px 7px !important}
  .traineeCompactHead{
    grid-template-columns:30px minmax(0,1fr) auto;
    gap:6px;
  }
  .traineeCompactAvatar{
    width:30px;
    height:30px;
    font-size:12px;
  }
  .traineeCompactName{font-size:11px}
  .traineeCompactId{font-size:6.5px}
  .traineeCompactProgress{font-size:9px}
  .traineeCompactNext,
  .traineeCompactDeadline{font-size:7px}
}


/* v2.03 compact booking form */
#booking .sheet{
  padding-top:11px !important;
}
#booking .title{
  font-size:18px !important;
  line-height:1.15 !important;
}
#booking .sub{
  line-height:1.25 !important;
}
#booking .sheet > div[style*="margin-top:8px"]{
  margin-top:6px !important;
}
#booking .sheet > div[style*="margin-top:10px"]{
  margin-top:7px !important;
  padding-top:7px !important;
}
#booking .grid{
  gap:5px !important;
}
#booking .field label{
  font-size:9px !important;
  margin-bottom:3px !important;
}
#booking input[type="date"],
#booking input[type="time"]{
  min-height:38px !important;
  height:38px !important;
  padding:5px 7px !important;
  font-size:13px !important;
  border-radius:9px !important;
}
#booking .field{
  margin-top:7px !important;
}
#booking textarea#note{
  min-height:56px !important;
  height:56px !important;
  padding:7px 9px !important;
  font-size:11px !important;
  border-radius:9px !important;
}
#booking .card{
  padding:8px 9px !important;
  margin:8px 0 !important;
  border-radius:11px !important;
}
#booking .card > div[style*="font-weight:900"]{
  font-size:12px !important;
}
#booking #openPolicyBtn{
  min-height:30px !important;
  height:30px !important;
  margin-top:5px !important;
  padding:4px 8px !important;
  font-size:9px !important;
}
#booking .card label{
  display:grid !important;
  grid-template-columns:24px minmax(0,1fr) !important;
  gap:7px !important;
  align-items:start !important;
  margin-top:7px !important;
  font-size:10px !important;
  line-height:1.28 !important;
}
#booking #policyAgree{
  width:22px !important;
  height:22px !important;
  margin:0 !important;
}
#booking #policyReadHint{
  margin-top:5px !important;
  font-size:8px !important;
  line-height:1.2 !important;
}
#booking #bookingSubmitBtn{
  min-height:42px !important;
  height:42px !important;
  margin-top:7px !important;
  font-size:12px !important;
  border-radius:10px !important;
}
@media(max-width:560px){
  #booking .sheet{
    padding:10px 11px calc(18px + env(safe-area-inset-bottom)) !important;
  }
  #booking .title{
    font-size:17px !important;
  }
  #booking input[type="date"],
  #booking input[type="time"]{
    min-height:36px !important;
    height:36px !important;
    font-size:12px !important;
  }
  #booking textarea#note{
    min-height:50px !important;
    height:50px !important;
  }
  #booking .card{
    padding:7px 8px !important;
  }
  #booking #bookingSubmitBtn{
    min-height:40px !important;
    height:40px !important;
  }
}
@media(max-width:390px){
  #booking .grid{
    grid-template-columns:1fr 1fr !important;
  }
  #booking input[type="date"],
  #booking input[type="time"]{
    font-size:11px !important;
  }
}


/* v2.04 clearer trainee progress */
.traineeCompactProgress{
  display:flex !important;
  flex-direction:column;
  align-items:flex-end;
  gap:1px;
}
.traineeCompactProgress b{
  font-size:11px;
  line-height:1;
}
.traineeCompactPct{
  font-size:7px;
  font-weight:1000;
  color:#647386;
}
.traineeCompactBar{
  height:5px !important;
  border-radius:999px !important;
  overflow:hidden;
  background:#e6ecf2 !important;
}

body{
  max-width:100%;
  overflow-x:hidden;
}


#historyModal{
  align-items:flex-end;
  overflow:hidden;
  overscroll-behavior:contain;
}
#historyModal .modalCard{
  width:100%;
  max-height:88dvh;
  overflow-y:auto !important;
  overflow-x:hidden;
  -webkit-overflow-scrolling:touch;
  overscroll-behavior:contain;
  touch-action:pan-y;
  padding-bottom:calc(24px + env(safe-area-inset-bottom));
}
#historyModal #myHistory{overflow:visible}
#surveyModal{
  align-items:flex-end;
  overflow:hidden;
}
#surveyModal .modalCard{
  width:100%;
  max-height:88dvh;
  overflow-y:auto !important;
  overflow-x:hidden;
  -webkit-overflow-scrolling:touch;
  overscroll-behavior:contain;
  touch-action:pan-y;
  padding-bottom:calc(24px + env(safe-area-inset-bottom));
}

@supports not (height:1dvh){
  #historyModal .modalCard{max-height:88vh}
}

.surveyCard{border:1px solid #d7ad45;border-radius:14px;background:#fffdf7;padding:12px;margin-top:10px}
.surveyStars{display:flex;gap:5px;flex-wrap:wrap;margin-top:5px}
.surveyStars button{border:1px solid #cbd4df;background:#fff;border-radius:8px;min-width:34px;height:34px;font-weight:900}
.surveyStars button.active{background:#0c2748;color:#fff;border-color:#0c2748}
.surveyField{margin-top:10px}
.surveyField label{display:block;font-size:11px;font-weight:900;margin-bottom:4px}
.surveyField textarea{width:100%;min-height:80px}

.currentTimeBar{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:10px;
  margin:9px 0 12px;
  padding:8px 11px;
  border:1px solid #d8e0ea;
  border-radius:11px;
  background:#fff;
  box-shadow:0 2px 7px rgba(12,39,72,.04);
}
.currentTimeLabel{
  font-size:9px;
  font-weight:1000;
  letter-spacing:.08em;
  color:#7b8797;
}
.currentTimeClock{
  font-size:19px;
  line-height:1;
  font-weight:1000;
  color:#0c2748;
  font-variant-numeric:tabular-nums;
  white-space:nowrap;
}
.currentTimeDate{
  font-size:9px;
  font-weight:850;
  color:#7b8797;
  margin-top:3px;
  text-align:right;
}


.trainingLimitNotice{
  margin:7px 0 8px;
  padding:8px 10px;
  border:1px solid #e2bd61;
  border-radius:10px;
  background:#fffaf0;
  color:#584316;
  font-size:10px;
  line-height:1.4;
}
.trainingLimitTitle{
  font-weight:1000;
  color:#8a6411;
  margin-bottom:2px;
}
.trainingLimitNotice.urgent{
  border-color:#d47f77;
  background:#fff6f5;
  color:#842d27;
}
.trainingLimitNotice.urgent .trainingLimitTitle{
  color:#a7372d;
}
/* v1.90 smart compact UI */
:root{
  --compact-gap:8px;
}

/* v1.93 ultra compact dashboard */
.adminCommand{
  margin:7px 0 9px !important;
  padding:8px !important;
  border-radius:13px !important;
}
.adminCommandHead{
  margin-bottom:6px !important;
  gap:6px !important;
  align-items:center !important;
}
.adminCommandTitle{
  font-size:15px !important;
  line-height:1.05 !important;
}
.adminCommandSub{
  font-size:8px !important;
  line-height:1.15 !important;
  margin-top:1px !important;
}
.adminCommandHead .btn{
  min-height:30px !important;
  padding:4px 8px !important;
  font-size:9px !important;
  border-radius:9px !important;
}
.adminDashGrid{
  gap:4px !important;
}
.adminDashTile{
  min-height:55px !important;
  padding:6px 8px !important;
  border-radius:10px !important;
}
.adminDashTile .label{
  font-size:9px !important;
  line-height:1 !important;
}
.adminDashTile .num{
  font-size:20px !important;
  line-height:.95 !important;
  margin-top:2px !important;
}
.adminDashTile .hint{
  font-size:7px !important;
  line-height:1.05 !important;
  margin-top:2px !important;
}
.adminCommand details{
  margin-top:5px !important;
}
.adminCommand details summary{
  min-height:32px !important;
  padding:6px 9px !important;
  font-size:10px !important;
  border-radius:9px !important;
}
.adminCommand .adminMiniGrid{
  gap:4px !important;
  margin-top:5px !important;
}
.adminCommand .adminMiniTile{
  min-height:31px !important;
  padding:5px 7px !important;
  border-radius:8px !important;
}
.adminCommand .adminMiniTile .name{
  font-size:8px !important;
}
.adminCommand .adminMiniTile .count{
  font-size:11px !important;
}
.adminTabs{
  gap:5px !important;
  margin:7px 0 9px !important;
}
.adminTabs .btn{
  min-height:39px !important;
  padding:6px 6px !important;
  font-size:10px !important;
  border-radius:10px !important;
}
@media(max-width:560px){
  .adminCommand{
    padding:7px !important;
  }
  .adminDashTile{
    min-height:52px !important;
    padding:5px 7px !important;
  }
  .adminDashTile .num{
    font-size:19px !important;
  }
}


/* v1.95 micro dashboard */
.adminCommand{
  padding:6px 7px !important;
  margin:5px 0 7px !important;
  border-radius:12px !important;
}
.adminCommandHead{
  display:grid !important;
  grid-template-columns:1fr auto !important;
  align-items:center !important;
  gap:5px !important;
  margin-bottom:4px !important;
}
.adminCommandTitle{
  font-size:13px !important;
  line-height:1 !important;
  margin:0 !important;
}
.adminCommandSub{
  display:none !important;
}
.adminCommandHead .btn{
  min-height:26px !important;
  height:26px !important;
  padding:3px 7px !important;
  font-size:8px !important;
  border-radius:8px !important;
}
.adminDashGrid{
  display:grid !important;
  grid-template-columns:repeat(4,minmax(0,1fr)) !important;
  gap:3px !important;
  margin-top:3px !important;
}
.adminDashTile{
  min-width:0 !important;
  min-height:43px !important;
  height:43px !important;
  padding:4px 3px !important;
  border-radius:8px !important;
  text-align:center !important;
  display:flex !important;
  flex-direction:column !important;
  align-items:center !important;
  justify-content:center !important;
}
.adminDashTile .label{
  font-size:7px !important;
  line-height:1.05 !important;
  white-space:nowrap !important;
  overflow:hidden !important;
  text-overflow:ellipsis !important;
  width:100% !important;
}
.adminDashTile .num{
  font-size:18px !important;
  line-height:.9 !important;
  margin-top:2px !important;
}
.adminDashTile .hint{
  display:none !important;
}
.adminCommand details{
  margin-top:4px !important;
}
.adminCommand details summary{
  min-height:26px !important;
  height:26px !important;
  padding:4px 7px !important;
  font-size:8px !important;
  border-radius:8px !important;
  display:flex !important;
  align-items:center !important;
  justify-content:space-between !important;
}
.adminCommand details[open] summary{
  margin-bottom:4px !important;
}
.adminCommand .adminMiniGrid{
  grid-template-columns:repeat(2,minmax(0,1fr)) !important;
  gap:3px !important;
  margin-top:3px !important;
}
.adminCommand .adminMiniTile{
  min-height:27px !important;
  padding:4px 6px !important;
  border-radius:7px !important;
}
.adminCommand .adminMiniTile .name{
  font-size:7px !important;
}
.adminCommand .adminMiniTile .count{
  font-size:10px !important;
}
.adminTabs{
  gap:4px !important;
  margin:5px 0 7px !important;
}
.adminTabs .btn{
  min-height:36px !important;
  height:36px !important;
  padding:5px 5px !important;
  font-size:9px !important;
  border-radius:9px !important;
}
@media(max-width:560px){
  .adminCommand{
    padding:5px 6px !important;
  }
  .adminDashGrid{
    grid-template-columns:repeat(4,minmax(0,1fr)) !important;
  }
  .adminDashTile{
    min-height:40px !important;
    height:40px !important;
    padding:3px 2px !important;
  }
  .adminDashTile .label{
    font-size:6.5px !important;
  }
  .adminDashTile .num{
    font-size:17px !important;
  }
  .adminTabs .btn{
    min-height:34px !important;
    height:34px !important;
    font-size:8.5px !important;
  }
}


/* v1.99 compact survey UI */
#surveySectionAdmin .card,
#surveySummaryDedicated .card,
#surveyAdminListDedicated .card,
#surveyDeleteManagerList .card{
  padding:7px 8px !important;
  margin-top:5px !important;
  border-radius:10px !important;
}
#surveySectionAdmin .title,
#surveyDeleteManagerList b{
  font-size:12px !important;
  line-height:1.15 !important;
}
#surveySectionAdmin .sub,
#surveySummaryDedicated .sub,
#surveyAdminListDedicated .sub,
#surveyDeleteManagerList .sub{
  font-size:8px !important;
  line-height:1.2 !important;
}
#surveySummaryDedicated .pill,
#surveyAdminListDedicated .pill{
  font-size:8px !important;
  min-height:22px !important;
  padding:3px 7px !important;
}
#surveyDeleteManagerList .btn.small{
  min-height:28px !important;
  height:28px !important;
  padding:4px 8px !important;
  font-size:9px !important;
  border-radius:8px !important;
}
#surveyDeleteManagerList .between{
  gap:6px !important;
  align-items:center !important;
}
#surveyDeleteManagerList{
  max-height:330px !important;
  overflow-y:auto !important;
  -webkit-overflow-scrolling:touch;
}
#surveySummaryDedicated{
  max-height:240px !important;
  overflow-y:auto !important;
}
#surveyAdminListDedicated{
  max-height:420px !important;
  overflow-y:auto !important;
  -webkit-overflow-scrolling:touch;
}
#surveySectionAdmin > .panel,
#surveySectionAdmin > .card{
  padding:9px !important;
}
#surveySectionAdmin .sectionTitle{
  font-size:16px !important;
}
#surveySectionAdmin details summary{
  min-height:30px !important;
  padding:5px 7px !important;
  font-size:9px !important;
}
.surveyCard{
  padding:9px !important;
  margin-top:7px !important;
  border-radius:11px !important;
}
.surveyField{
  margin-top:7px !important;
}
.surveyField label{
  font-size:9px !important;
  margin-bottom:3px !important;
}
.surveyStars{
  gap:3px !important;
}
.surveyStars button{
  min-width:30px !important;
  width:30px !important;
  height:30px !important;
  font-size:10px !important;
  border-radius:7px !important;
}
.surveyField textarea{
  min-height:60px !important;
  font-size:11px !important;
  padding:7px !important;
}
@media(max-width:560px){
  #surveyDeleteManagerList{
    max-height:300px !important;
  }
  #surveyAdminListDedicated{
    max-height:360px !important;
  }
  #surveySummaryDedicated .card,
  #surveyAdminListDedicated .card,
  #surveyDeleteManagerList .card{
    padding:6px 7px !important;
  }
}


/* v2.00 admin training deadline */
.adminDeadlineLine{
  margin-top:3px;
  font-size:8px;
  line-height:1.15;
  font-weight:850;
  color:#68768a;
  white-space:normal;
}
.adminDeadlineLine.urgent{
  color:#9a6a00;
  font-weight:1000;
}
.adminDeadlineLine.expired{
  color:#a7372d;
  font-weight:1000;
}
.adminDeadlineLine.done{
  color:#2f7b4b;
  font-weight:1000;
}


/* v2.01 booking modal mobile fix */
#booking{
  align-items:flex-end;
  overflow:hidden;
  overscroll-behavior:contain;
}
#booking .sheet{
  width:min(100%,680px) !important;
  max-width:100% !important;
  max-height:92dvh !important;
  margin:0 auto !important;
  padding:14px 14px calc(22px + env(safe-area-inset-bottom)) !important;
  overflow-y:auto !important;
  overflow-x:hidden !important;
  -webkit-overflow-scrolling:touch;
  overscroll-behavior:contain;
  touch-action:pan-y;
  border-radius:18px 18px 0 0 !important;
}
#booking .grid{
  min-width:0 !important;
  max-width:100% !important;
}
#booking .field{
  min-width:0 !important;
  max-width:100% !important;
}
#booking input,
#booking textarea,
#booking select{
  display:block;
  width:100% !important;
  max-width:100% !important;
  min-width:0 !important;
  box-sizing:border-box !important;
}
#booking input[type="date"],
#booking input[type="time"]{
  -webkit-appearance:none;
  appearance:none;
  overflow:hidden;
}
#booking textarea{
  min-height:82px !important;
}
#booking .card{
  max-width:100% !important;
  overflow:hidden !important;
}
#booking #bookingSubmitBtn{
  position:sticky;
  bottom:0;
  z-index:2;
  margin-top:10px !important;
  margin-bottom:0 !important;
  box-shadow:0 -6px 14px rgba(233,238,244,.9);
}
@supports not (height:1dvh){
  #booking .sheet{max-height:92vh !important}
}
@media(max-width:560px){
  #booking .sheet{
    width:100% !important;
    padding:12px 12px calc(20px + env(safe-area-inset-bottom)) !important;
  }
  #booking .grid{
    grid-template-columns:minmax(0,1fr) minmax(0,.78fr) !important;
    gap:6px !important;
  }
  #booking .field label{
    font-size:10px !important;
  }
  #booking input[type="date"],
  #booking input[type="time"]{
    min-height:42px !important;
    height:42px !important;
    padding:7px 8px !important;
    font-size:14px !important;
  }
  #booking textarea{
    min-height:72px !important;
  }
  #booking .card{
    padding:9px !important;
    margin:9px 0 !important;
  }
  #booking #openPolicyBtn{
    margin-top:6px !important;
  }
  #booking #bookingSubmitBtn{
    min-height:46px !important;
  }
}
@media(max-width:390px){
  #booking .grid{
    grid-template-columns:1fr !important;
  }
  #booking .grid .field + .field{
    margin-top:2px !important;
  }
}

body{
  padding-bottom:88px !important;
}
.adminHero{
  padding:16px 16px !important;
  border-radius:18px !important;
}
.adminHero .title{
  font-size:25px !important;
  line-height:1.05 !important;
}
.adminHero .sub{
  font-size:12px !important;
  line-height:1.35 !important;
}
.adminHero .pill,
.adminHero .btn{
  min-height:38px !important;
  padding:8px 12px !important;
  font-size:12px !important;
}
.currentTimeBar{
  margin:7px 0 9px !important;
  padding:6px 10px !important;
  min-height:48px !important;
  border-radius:10px !important;
}
.currentTimeLabel{
  font-size:8px !important;
}
.currentTimeClock{
  font-size:18px !important;
}
.currentTimeDate{
  font-size:8px !important;
}
.adminDashboard{
  padding:12px !important;
  border-radius:16px !important;
  margin-top:9px !important;
}
.adminDashboard .sectionTitle{
  font-size:18px !important;
}
.adminDashGrid{
  gap:7px !important;
}
.adminDashTile{
  min-height:82px !important;
  padding:10px 11px !important;
  border-radius:13px !important;
}
.adminDashTile .label{
  font-size:11px !important;
}
.adminDashTile .num{
  font-size:28px !important;
  line-height:1 !important;
  margin-top:3px !important;
}
.adminDashTile .hint{
  font-size:8px !important;
  margin-top:4px !important;
}
.adminDashboard details{
  margin-top:8px !important;
}
.adminDashboard details summary{
  min-height:42px !important;
  padding:10px 12px !important;
  font-size:12px !important;
}
.adminCommand{
  gap:7px !important;
  margin:10px 0 !important;
}
.adminCommand .btn{
  min-height:48px !important;
  padding:9px 8px !important;
  font-size:12px !important;
  border-radius:12px !important;
}
.section{
  margin:12px 0 7px !important;
  font-size:18px !important;
}
.card,.panel,.completedAdminBox{
  border-radius:14px !important;
}
.card{
  padding:11px !important;
}
.panel{
  padding:12px !important;
}
.title{
  line-height:1.22 !important;
}
.sub{
  line-height:1.35 !important;
}
.btn{
  min-height:40px;
}
.btn.small{
  min-height:34px !important;
  padding:6px 10px !important;
  font-size:11px !important;
}
.reservationCard{
  padding:12px !important;
  margin-top:8px !important;
  border-radius:14px !important;
}
.completedAdminBox{
  padding:12px !important;
  margin-top:10px !important;
}
.instructorRanking > *{
  margin-top:6px !important;
}
#surveySectionAdmin .card{
  margin-top:8px !important;
}
.historyLauncher{
  margin-top:8px !important;
}
.historyLauncher .btn{
  min-height:36px !important;
  font-size:11px !important;
  padding:7px 10px !important;
}
.bottomNav{
  min-height:60px !important;
}
.bottomNav .btn{
  min-height:46px !important;
}
@media(max-width:560px){
  .wrap{
    padding:10px 12px 72px !important;
  }
  .adminHero{
    padding:14px 14px !important;
  }
  .adminHero .title{
    font-size:23px !important;
  }
  .adminDashTile{
    min-height:76px !important;
    padding:9px 10px !important;
  }
  .adminDashTile .num{
    font-size:25px !important;
  }
  .adminCommand{
    grid-template-columns:repeat(2,minmax(0,1fr)) !important;
  }
  .adminCommand .btn{
    min-height:46px !important;
  }
}

body{
  margin:0;
  background:
    linear-gradient(180deg,#dfe7f0 0,#edf2f7 220px,#eef3f8 100%);
  color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans JP",sans-serif;
}
body:before{
  content:"";
  display:block;
  position:fixed;
  inset:0 0 auto 0;
  height:6px;
  background:linear-gradient(90deg,var(--gold),#fff0,var(--gold));
  z-index:100;
  pointer-events:none;
}
a{color:inherit;text-decoration:none}
.wrap{max-width:900px;margin:auto;padding:18px 14px 100px}
.header{
  position:relative;
  overflow:hidden;
  background:linear-gradient(135deg,var(--navy) 0%,var(--navy2) 58%,#123c66 100%);
  color:#fff;
  padding:20px;
  border-radius:20px;
  border:1px solid #ffffff20;
  box-shadow:0 14px 36px #06182a30;
  margin-bottom:14px;
}
.header:after{
  content:"POLICE";
  position:absolute;
  right:-12px;
  top:4px;
  font-size:64px;
  line-height:1;
  font-weight:1000;
  letter-spacing:.08em;
  color:#ffffff08;
  transform:rotate(-3deg);
  pointer-events:none;
  z-index:0;
}
.header > *{
  position:relative;
  z-index:2;
}
.header a,.header button{
  position:relative;
  z-index:3;
  pointer-events:auto;
}
.header .brand{font-size:25px;font-weight:950;letter-spacing:.03em}
.header .sub{color:#d6e3f2}
.badge{
  display:inline-flex;
  align-items:center;
  gap:5px;
  background:linear-gradient(180deg,var(--gold2),var(--gold));
  color:#12233a;
  padding:5px 10px;
  border-radius:999px;
  font-size:11px;
  font-weight:950;
  border:1px solid #fff8;
  box-shadow:inset 0 1px #fff8;
  margin-bottom:8px;
}
.sub{color:var(--muted);font-size:13px}
.top,.between,.row{display:flex;gap:10px;align-items:center}
.between{justify-content:space-between}
.row{flex-wrap:wrap}

.btn{
  border:1px solid var(--line);
  background:#fff;
  color:var(--text);
  padding:11px 14px;
  border-radius:12px;
  font-weight:850;
  cursor:pointer;
  box-shadow:0 1px 2px #08192c0d;
}
.btn:hover{filter:brightness(.99)}
.btn:active{transform:translateY(1px)}
.btn.primary{
  background:linear-gradient(180deg,#1d65b8,#164f92);
  color:#fff;
  border-color:#164f92;
  box-shadow:0 6px 14px #164f9228;
}
.btn.dark{
  background:linear-gradient(180deg,#0b223f,#06182d);
  color:#fff;
  border-color:#06182d;
}
.btn.danger{color:var(--danger);border-color:#efb4ae;background:#fff7f6}
.btn.small{padding:8px 10px;font-size:12px}

.card,.stat{
  background:var(--card);
  border:1px solid #cfd8e4;
  border-radius:18px;
  padding:16px;
  box-shadow:0 4px 16px #0a20350a;
}
.card{margin:12px 0}
.card:has(.title){position:relative}
.title{font-size:18px;font-weight:950;letter-spacing:.01em}
.meta{display:flex;flex-wrap:wrap;gap:8px;color:var(--muted);font-size:13px;margin:8px 0}
.pill{
  display:inline-flex;
  align-items:center;
  border-radius:999px;
  background:#e7edf4;
  color:#26384c;
  padding:5px 9px;
  font-size:12px;
  font-weight:850;
  border:1px solid #d4dde7;
}
.pill.pending{background:#fff5d9;color:#8a5600;border-color:#efd99e}
.pill.reserved{background:#e9f2ff;color:#164f92;border-color:#bdd5f5}
.pill.completed{background:#e8f7ef;color:#147d43;border-color:#bfe3cf}
.pill.cancelled,.pill.absent,.pill.expired{background:#fff0ef;color:var(--danger);border-color:#efc0bc}
.expiredReadOnly{
  border-left:5px solid #b45f06;
  background:#fffaf4;
}


.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.stat{
  position:relative;
  overflow:hidden;
  background:linear-gradient(180deg,#fff,#f9fbfd);
}
.stat:before{
  content:"";
  position:absolute;
  left:0;top:0;bottom:0;
  width:4px;
  background:var(--navy3);
}
.stat b{display:block;font-size:26px;margin-top:5px}
.section{
  display:flex;
  align-items:center;
  gap:8px;
  font-weight:950;
  font-size:18px;
  margin:24px 2px 9px;
  color:#0b1d31;
}
.section:before{
  content:"";
  width:5px;
  height:20px;
  border-radius:99px;
  background:linear-gradient(180deg,var(--gold),#b58b29);
  box-shadow:0 0 0 2px #fff8;
}
.empty{text-align:center;color:var(--muted);padding:38px 10px}

input,textarea,select{
  width:100%;
  border:1px solid #c6d1de;
  border-radius:12px;
  padding:12px 13px;
  font:inherit;
  background:#fff;
  color:var(--text);
  box-shadow:inset 0 1px 2px #0b1e3108;
}
input:focus,textarea:focus,select:focus{
  outline:none;
  border-color:#6b94c4;
  box-shadow:0 0 0 3px #1659a714;
}
textarea{min-height:90px}
.field{margin:12px 0}
.field label{
  display:block;
  font-size:12px;
  color:#52647a;
  font-weight:850;
  margin-bottom:6px;
}
.formgrid{display:grid;grid-template-columns:1fr 1fr;gap:10px}

.notice{
  padding:11px 12px;
  border-radius:12px;
  background:#eaf3ff;
  color:#164f92;
  font-size:13px;
  margin:10px 0;
  border:1px solid #c8dbf3;
}
.notice.error{background:#fff0f0;color:#b42318;border-color:#efc2c2}
.notice.success{background:#eaf8ef;color:#147d43;border-color:#c5e8d2}

.modal{
  position:fixed;
  inset:0;
  background:#061527b8;
  backdrop-filter:blur(3px);
  display:none;
  align-items:flex-end;
  justify-content:center;
  z-index:30;
}
.modal.open{display:flex}
#policyModal{z-index:80}
#policyModal .sheet{max-height:88vh}
.sheet{
  background:linear-gradient(180deg,#fff,#f8fafc);
  width:100%;
  max-width:640px;
  max-height:92vh;
  overflow:auto;
  border-radius:24px 24px 0 0;
  padding:20px;
  padding-bottom:calc(22px + env(safe-area-inset-bottom));
  border-top:4px solid var(--gold);
  box-shadow:0 -18px 50px #06152738;
}
.login{max-width:430px;margin:60px auto 0}

.footerNav{
  position:fixed;
  left:0;right:0;bottom:0;
  background:#fffffffa;
  border-top:1px solid var(--line);
  display:flex;
  gap:10px;
  padding:8px 14px calc(8px + env(safe-area-inset-bottom));
  z-index:20;
  box-shadow:0 -8px 24px #06152712;
}
.footerNav a{
  flex:1;
  text-align:center;
  padding:12px;
  border-radius:12px;
  font-weight:950;
}
.footerNav .active{
  background:linear-gradient(180deg,#0b223f,#06182d);
  color:#fff;
  box-shadow:inset 0 0 0 1px #ffffff12;
}

.res{border-top:1px solid var(--line);padding:13px 0}
.res:first-child{border-top:0}
.statusButtons{display:flex;gap:6px;flex-wrap:wrap;margin-top:9px}
.menuTabs{
  display:grid;
  grid-template-columns:repeat(2,1fr);
  gap:9px;
  margin:14px 0;
}
.menuTabs .btn{
  width:100%;
  padding:13px 9px;
  border-radius:14px;
  font-weight:900;
}
.menuTabs .btn.dark{
  box-shadow:inset 0 -3px 0 #d7ad454d,0 6px 16px #06182d20;
}
.profileHead{display:flex;gap:12px;align-items:center}
.avatar{
  width:50px;height:50px;border-radius:50%;
  background:linear-gradient(180deg,#eaf2fb,#dae7f6);
  border:2px solid #bfd1e4;
  display:flex;align-items:center;justify-content:center;
  font-weight:950;color:var(--blue);
}

.traineeCard{border-left:4px solid var(--navy3)}
#programList .card{border-top:3px solid #d7ad4555}
#instructorList .card{border-left:4px solid #d7ad45}
#trainingList .card{border-left:4px solid #164f92}


/* Compact trainee dashboard */
#traineeApp .header{padding:15px 16px;border-radius:17px;margin-bottom:10px}
#traineeApp .header .brand{font-size:21px}
#traineeApp .header .badge{padding:4px 8px;margin-bottom:5px}
#traineeApp .section{font-size:16px;margin:16px 2px 7px}
#traineeApp .section:before{height:17px;width:4px}
#traineeApp .profileCard{padding:12px}
#traineeApp .profileHead{gap:9px}
#traineeApp .avatar{width:40px;height:40px}
#traineeApp .grid{gap:7px;margin-top:10px}
#traineeApp .stat{padding:10px 12px;border-radius:13px;min-height:72px}
#traineeApp .stat b{font-size:22px;margin-top:2px}
#traineeApp .stat .sub{font-size:11px}
#traineeApp .card{padding:12px;border-radius:15px;margin:8px 0}
#traineeApp .title{font-size:16px}
#traineeApp .meta{margin:5px 0;font-size:12px}
#traineeApp .pill{padding:4px 8px;font-size:11px}


/* Admin command dashboard - v1.67 */
.adminCommand{
  margin:12px 0 16px;
  padding:12px;
  border:1px solid #cad7e6;
  border-radius:17px;
  background:linear-gradient(180deg,#f9fbfe,#eef4fa);
}
.adminCommandHead{display:flex;align-items:flex-end;justify-content:space-between;gap:8px;margin-bottom:10px}
.adminCommandTitle{font-size:17px;font-weight:1000;color:#0d223c}
.adminCommandSub{font-size:10px;color:#738096;font-weight:800;margin-top:2px}
.adminDashGrid{display:grid;grid-template-columns:repeat(2,1fr);gap:8px}
.adminDashTile{
  appearance:none;-webkit-appearance:none;
  border:1px solid #c7d4e3;
  border-radius:14px;
  background:#fff;
  padding:11px;
  min-height:86px;
  text-align:left;
  box-shadow:0 3px 10px rgba(18,48,79,.05);
}
.adminDashTile:active{transform:scale(.985)}
.adminDashTile .label{font-size:11px;font-weight:900;color:#68778b}
.adminDashTile .num{font-size:27px;font-weight:1000;color:#0b2d56;line-height:1.05;margin-top:6px}
.adminDashTile .hint{font-size:9px;color:#8a96a7;margin-top:4px;font-weight:800}
.adminDashTile.alert{border-color:#e0b954;background:#fffdf5}
.adminDashTile.alert .num{color:#9a6700}
.adminDashTile.good{border-color:#d7ad45;background:#fffaf0}
.adminDashTile.good .num{color:#8b6715}
.adminDashSectionTitle{font-size:12px;font-weight:1000;color:#0d223c;margin:13px 2px 7px}
.adminMiniGrid{display:grid;grid-template-columns:repeat(2,1fr);gap:7px}
.adminMiniTile{
  appearance:none;-webkit-appearance:none;
  border:1px solid #d3dce7;border-radius:12px;background:#fff;padding:9px;text-align:left;
}
.adminMiniTile .between{gap:6px}
.adminMiniTile .name{font-size:10px;font-weight:950;color:#566579}
.adminMiniTile .count{font-size:19px;font-weight:1000;color:#0d223c}
.adminMiniTile.warn .count{color:#a15c00}

.adminDashDetails{
  margin-top:10px;
  border:1px solid #d3dce7;
  border-radius:13px;
  background:#fff;
  overflow:hidden;
}
.adminDashDetails summary{
  list-style:none;
  cursor:pointer;
  padding:11px 12px;
  font-size:12px;
  font-weight:1000;
  color:#0d223c;
  display:flex;
  align-items:center;
  justify-content:space-between;
}
.adminDashDetails summary::-webkit-details-marker{display:none}
.adminDashDetails summary::after{content:"＋";font-size:18px;color:#718096}
.adminDashDetails[open] summary::after{content:"−"}
.adminDashDetailsBody{padding:0 10px 10px}
.adminDashTile.compact{
  min-height:72px;
  padding:10px;
}
.adminDashTile.compact .num{font-size:24px}
.adminDashTile.compact .hint{font-size:8px}
#reservationsSection,#traineeSection,#expiredAdminList{scroll-margin-top:18px}
.adminDashboardFilter{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding:9px 10px;margin-bottom:9px;border-radius:11px;background:#eef4fb;border:1px solid #c6d5e5;
  font-size:11px;font-weight:900;color:#0d223c;
}
@media(max-width:370px){
  .adminDashTile{padding:9px;min-height:80px}
  .adminDashTile .num{font-size:24px}
}

/* Smart compact admin dashboard - v1.11 */
#adminView .wrap{max-width:760px;padding-bottom:88px}
#adminView .header{
  padding:14px 16px;
  border-radius:17px;
  margin-bottom:10px;
}
#adminView .header .brand{font-size:22px;line-height:1.15}
#adminView .header .badge{
  padding:4px 9px;
  margin-bottom:5px;
  font-size:10px;
}
#adminView .header .sub{font-size:12px;line-height:1.35}
#adminView .header .between{gap:8px}
#adminView .header .row{
  gap:6px;
  justify-content:flex-end;
  max-width:255px;
}
#adminView .header .btn.small{
  padding:7px 9px;
  font-size:11px;
  border-radius:10px;
}
#adminView > .wrap > .grid{
  gap:7px;
  grid-template-columns:repeat(4,1fr);
}
#adminView > .wrap > .grid .stat{
  min-height:68px;
  padding:9px 10px;
  border-radius:13px;
}
#adminView > .wrap > .grid .stat .sub{
  font-size:10px;
  white-space:nowrap;
}
#adminView > .wrap > .grid .stat b{
  font-size:22px;
  margin-top:2px;
  line-height:1.05;
}
#adminView .menuTabs{
  gap:7px;
  margin:9px 0 10px;
}
#adminView .menuTabs .btn{
  min-height:42px;
  padding:9px 7px;
  border-radius:12px;
  font-size:12px;
}
#adminView .section{
  margin:13px 2px 7px;
  font-size:16px;
}
#adminView .section:before{width:4px;height:17px}
#adminView #reservationsSection > .section{
  margin-top:10px;
  font-size:17px;
}
#adminView #reservationsSection > .card{
  margin-top:7px;
  margin-bottom:8px;
  padding:12px;
  border-radius:15px;
}
#adminView #reservationControlList .card{
  margin:8px 0;
  padding:12px;
  border-radius:15px;
}
#adminView #reservationControlList .title{font-size:16px}
#adminView #reservationControlList .field{margin:9px 0}
#adminView #reservationControlList input,
#adminView #reservationControlList select{padding:10px 11px}
#adminView #reservationControlList .btn.primary{padding:10px 12px}
#adminView .footerNav{
  padding-top:5px;
  padding-bottom:calc(5px + env(safe-area-inset-bottom));
  gap:8px;
}
#adminView .footerNav a{
  padding:9px;
  border-radius:11px;
  font-size:14px;
}

@media(max-width:700px){
  #adminView > .wrap > .grid{grid-template-columns:repeat(4,1fr);gap:6px}
  #adminView > .wrap > .grid .stat{min-width:0;padding:8px 7px;min-height:64px}
  #adminView > .wrap > .grid .stat .sub{font-size:9px;letter-spacing:-.02em}
  #adminView > .wrap > .grid .stat b{font-size:20px}
  #adminView .header .between{align-items:flex-start}
  #adminView .header .row{max-width:220px}

  .grid{grid-template-columns:1fr 1fr}
  .formgrid{grid-template-columns:1fr}
  .header .between{align-items:flex-start}
  .top{align-items:flex-start}
  .header:after{font-size:48px;right:-18px;top:14px}
  .menuTabs{grid-template-columns:repeat(2,1fr)}
}

/* automatic instructor completion stamp - police seal */
.instructorStamp{
  width:76px;height:76px;border-radius:50%;
  display:flex;flex-direction:column;align-items:center;justify-content:center;
  text-align:center;line-height:1.02;transform:rotate(-5deg);
  font-weight:950;color:#0a2748;background:#fff;
  border:3px solid #0a2748;
  box-shadow:
    inset 0 0 0 3px #fff,
    inset 0 0 0 5px #d6ae35,
    inset 0 0 0 7px #0a2748,
    0 4px 10px rgba(10,39,72,.16);
  flex:0 0 76px;position:relative;overflow:hidden;
}
.instructorStamp:before,.instructorStamp:after{
  content:"";position:absolute;left:13px;right:13px;height:1px;background:#d6ae35;
}
.instructorStamp:before{top:25px}.instructorStamp:after{bottom:22px}
.instructorStamp .stStar{
  font-size:12px;line-height:1;color:#d6ae35;margin-bottom:2px;
}
.instructorStamp .stTop{
  font-size:6px;letter-spacing:1px;color:#0a2748;font-weight:950;
}
.instructorStamp .stName{
  font-size:9px;max-width:56px;line-height:1.05;white-space:normal;
  word-break:break-word;overflow-wrap:anywhere;margin:4px 0 3px;
  display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;
}
.instructorStamp .stName.long{font-size:7px;max-width:58px}
.instructorStamp .stDone{
  font-size:7px;letter-spacing:.9px;color:#0a2748;font-weight:950;
}
.completedHistory{display:flex;gap:10px;align-items:center}.completedHistoryMain{min-width:0;flex:1}
.trainingProgressGrid{display:grid;grid-template-columns:1fr;gap:9px;margin-top:9px}
.trainingProgressCard{background:#fff;border:1px solid #d9e1ec;border-radius:14px;padding:11px 12px;box-shadow:0 2px 8px rgba(10,34,61,.05)}
.trainingProgressCard.done{border-left:5px solid #d6ae35}
.trainingProgressRow{display:flex;align-items:center;justify-content:space-between;gap:10px}
.trainingProgressMain{min-width:0;flex:1}
.trainingProgressTitle{font-weight:900;font-size:14px;line-height:1.35;color:#0d223c}
.trainingProgressMeta{font-size:11px;color:#758195;margin-top:5px}
.trainingProgressEmpty{width:66px;height:66px;border:2px dashed #ccd5e2;border-radius:50%;display:flex;align-items:center;justify-content:center;text-align:center;font-size:9px;color:#9aa6b5;flex:0 0 66px}
.dashboardProgressBox{margin-top:14px;padding-top:12px;border-top:1px solid #e4e9f0}
.dashboardProgressHead{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:4px}
.dashboardProgressTitle{font-size:15px;font-weight:950;color:#0d223c}
.historyLauncher{display:flex;justify-content:flex-end;margin:12px 0 4px}
.historyLauncher .btn{min-height:42px}
@media(max-width:520px){
 .instructorStamp{width:68px;height:68px;flex-basis:68px}
 .instructorStamp .stName{font-size:8px;max-width:50px}
 .instructorStamp .stName.long{font-size:6px;max-width:52px}
 .trainingProgressEmpty{width:60px;height:60px;flex-basis:60px}
}

/* compact trainee progress dashboard */
#mySummary.compactSummary{background:transparent!important;border:0!important;box-shadow:none!important;padding:0!important;margin:0!important}
.compactUserRow{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:0 0 7px;padding:0 2px}
#playerNameRequiredModal{z-index:120}
#playerNameRequiredModal .modalCard{max-width:520px}
.playerNameEditBtn{margin-left:auto;flex:0 0 auto}
.compactUserName{font-weight:900;font-size:13px;color:#0d223c}
.compactUserSub{font-size:10px;color:#7a8798;margin-top:1px}
.dashboardProgressBox{margin-top:0!important;padding-top:0!important;border-top:0!important}
.dashboardProgressHead{margin:0 0 6px!important}
.dashboardProgressTitle{font-size:14px!important}
.trainingProgressGrid{gap:7px!important;margin-top:6px!important}
.trainingProgressCard{padding:8px 10px!important;border-radius:12px!important;min-height:62px}
.trainingProgressRow{gap:8px!important}
.trainingProgressTitle{font-size:13px!important}
.trainingProgressMeta{font-size:10px!important;margin-top:3px!important}
.trainingProgressEmpty{width:50px!important;height:50px!important;flex-basis:50px!important;font-size:8px!important}
.instructorStamp{width:56px!important;height:56px!important;flex-basis:56px!important;border-width:2px!important;box-shadow:inset 0 0 0 2px #fff,inset 0 0 0 4px #d6ae35,inset 0 0 0 6px #0a2748,0 3px 8px rgba(10,39,72,.14)!important}
.instructorStamp:before,.instructorStamp:after{left:9px!important;right:9px!important}
.instructorStamp:before{top:18px!important}.instructorStamp:after{bottom:16px!important}
.instructorStamp .stStar{font-size:8px!important}
.instructorStamp .stTop{font-size:4px!important;letter-spacing:.6px!important}
.instructorStamp .stName{font-size:7px!important;max-width:42px!important;margin:2px 0!important}
.instructorStamp .stName.long{font-size:6px!important;max-width:44px!important}
.instructorStamp .stDone{font-size:5px!important;letter-spacing:.5px!important}
.historyLauncher{margin:9px 0 2px!important}


/* training ledger / driving-school style record */
.trainingLedger{
  background:#fff;border:1px solid #d5dde8;border-radius:14px;
  overflow:hidden;box-shadow:0 2px 8px rgba(10,34,61,.05);
}
.trainingLedgerHeader{
  padding:10px 12px;background:#f7f9fc;border-bottom:1px solid #d9e1ec;
}
.trainingLedgerTitle{font-weight:950;font-size:14px;color:#0d223c}
.trainingLedgerMeta{display:flex;flex-wrap:wrap;gap:8px 14px;margin-top:4px;font-size:10px;color:#6f7d8f}
.trainingLedgerMeta b{color:#0d223c}
.trainingLedgerRows{display:block}
.trainingLedgerRow{
  display:grid;grid-template-columns:minmax(0,1fr) 64px 76px 58px;
  align-items:center;gap:6px;padding:8px 9px;border-bottom:1px solid #e7ebf0;
  min-height:62px;
}
.trainingLedgerRow:last-child{border-bottom:0}
.trainingLedgerRow.done{background:#fffdf6}
.trainingLedgerName{min-width:0}
.trainingLedgerName .main{font-size:12px;font-weight:900;line-height:1.3;color:#0d223c}
.trainingLedgerName .sub{font-size:9px;color:#8490a0;margin-top:2px}
.trainingLedgerStatus{text-align:center;font-size:9px;font-weight:900}
.trainingLedgerStatus .doneLabel{
  display:inline-block;padding:4px 6px;border-radius:999px;
  background:#edf8f1;color:#187a42;border:1px solid #bfe5cc;
}
.trainingLedgerStatus .pendingLabel{
  display:inline-block;padding:4px 6px;border-radius:999px;
  background:#f5f6f8;color:#7f8a99;border:1px solid #dde2e8;
}
.trainingLedgerInstructor{
  font-size:9px;line-height:1.25;color:#5f6d7e;text-align:center;
  word-break:break-word;
}
.trainingLedgerStamp{display:flex;justify-content:center}
.trainingLedger .instructorStamp{
  width:48px!important;height:48px!important;flex-basis:48px!important;
  border-width:2px!important;
  box-shadow:inset 0 0 0 2px #fff,inset 0 0 0 4px #d6ae35,inset 0 0 0 5px #0a2748!important;
  transform:rotate(-4deg)!important;
}
.trainingLedger .instructorStamp:before,.trainingLedger .instructorStamp:after{
  left:8px!important;right:8px!important;
}
.trainingLedger .instructorStamp:before{top:15px!important}
.trainingLedger .instructorStamp:after{bottom:14px!important}
.trainingLedger .instructorStamp .stStar{font-size:7px!important}
.trainingLedger .instructorStamp .stTop{font-size:3.7px!important;letter-spacing:.4px!important}
.trainingLedger .instructorStamp .stName{font-size:6px!important;max-width:36px!important;margin:1px 0!important}
.trainingLedger .instructorStamp .stName.long{font-size:5px!important;max-width:38px!important}
.trainingLedger .instructorStamp .stDone{font-size:4px!important;letter-spacing:.35px!important}
.trainingLedgerEmptyStamp{
  width:46px;height:46px;border:1.5px dashed #d5dce5;border-radius:50%;
  display:flex;align-items:center;justify-content:center;font-size:8px;color:#a5afbc;
}
@media(max-width:520px){
  .trainingLedgerRow{
    grid-template-columns:minmax(0,1fr) 52px 66px 50px;
    gap:4px;padding:7px 7px;min-height:58px;
  }
  .trainingLedgerName .main{font-size:11px}
  .trainingLedgerName .sub{font-size:8px}
  .trainingLedgerInstructor{font-size:8px}
}


/* mobile driving-school style ledger grid */
.ledgerScroll{
  overflow-x:auto;
  -webkit-overflow-scrolling:touch;
  padding-bottom:6px;
  border:1px solid #cfd7e1;
  border-radius:12px;
  background:#fff;
}
.ledgerPaper{
  min-width:760px;
  background:#fff;
  color:#111827;
}
.ledgerTop{
  display:flex;justify-content:space-between;align-items:center;
  padding:8px 10px;border-bottom:2px solid #111;
  font-size:11px;background:#fafafa;
}
.ledgerTop b{font-size:13px}
.ledgerTable{
  display:grid;
  grid-template-columns:72px repeat(8, 90px);
  border-top:1px solid #111;
  border-left:1px solid #111;
}
.ledgerCell{
  min-height:62px;
  border-right:1px solid #111;
  border-bottom:1px solid #111;
  display:flex;
  align-items:center;
  justify-content:center;
  text-align:center;
  padding:4px;
  font-size:10px;
  line-height:1.2;
  background:#fff;
  position:relative;
}
.ledgerCell.label{
  font-weight:900;
  background:#f7f7f7;
  font-size:10px;
}
.ledgerCell.item{
  flex-direction:column;
  gap:2px;
}
.ledgerCell .itemNo{
  position:absolute;
  top:2px;right:4px;
  font-size:8px;color:#6b7280;
}
.ledgerCell .itemTitle{
  font-weight:900;
  font-size:10px;
  max-width:74px;
  line-height:1.15;
}
.ledgerCell .itemTeacher{
  font-size:8px;
  color:#64748b;
  margin-top:1px;
}
.ledgerCell.done{background:#fffdf5}
.ledgerCell.pending{background:#fff}
.ledgerCell.empty{background:#fbfbfb;color:#c0c6cf}
.ledgerStampMini{
  width:48px;height:48px;border-radius:50%;
  border:2px solid #0a2748;
  display:flex;flex-direction:column;align-items:center;justify-content:center;
  color:#0a2748;background:#fff;
  box-shadow:inset 0 0 0 2px #fff,inset 0 0 0 4px #d6ae35;
  transform:rotate(-4deg);
  font-weight:950;
  line-height:1.02;
  padding:3px;
}
.ledgerStampMini .s1{
  font-size:7px;
  font-weight:950;
  letter-spacing:.3px;
  color:#b48b17;
  margin-bottom:2px;
}
.ledgerStampMini .s2{
  font-size:8px;
  font-weight:950;
  max-width:38px;
  line-height:1.05;
  text-align:center;
  white-space:normal;
  overflow-wrap:anywhere;
  word-break:break-word;
  display:-webkit-box;
  -webkit-line-clamp:2;
  -webkit-box-orient:vertical;
  overflow:hidden;
}
.ledgerStampMini .s2.long{
  font-size:6px;
  max-width:40px;
}
.ledgerStampMini .s3{
  font-size:6px;
  font-weight:950;
  letter-spacing:.4px;
  margin-top:2px;
}
.ledgerLegend{
  display:flex;gap:8px;align-items:center;
  padding:7px 9px;
  font-size:9px;color:#64748b;background:#fafafa;
  border-top:1px solid #d9dee6;
}
@media(max-width:520px){
 .ledgerScroll{margin-left:-2px;margin-right:-2px}
 .ledgerPaper{min-width:754px}
 .ledgerTable{grid-template-columns:66px repeat(8,86px)}
 .ledgerCell{min-height:58px}
 .ledgerCell .itemTitle{font-size:8px;max-width:70px}
}


.ledgerCell .completionSealWrap{
  display:flex;
  flex-direction:column;
  align-items:center;
  justify-content:center;
  gap:3px;
  width:100%;
}
.ledgerCell .completionTeacher{
  font-size:7px;
  line-height:1.1;
  color:#667386;
  max-width:72px;
  white-space:normal;
  word-break:break-word;
  text-align:center;
}
.ledgerCell .completionDate{
  font-size:7px;
  line-height:1;
  font-weight:900;
  color:#0d223c;
  letter-spacing:.1px;
  white-space:nowrap;
  text-align:center;
}
.ledgerPendingSeal{
  width:44px;
  height:44px;
  border:2px dashed #d5dce5;
  border-radius:50%;
  display:flex;
  align-items:center;
  justify-content:center;
  color:#b2bbc6;
  font-size:8px;
  background:#fcfcfd;
}



.completionHero{
  position:relative;overflow:hidden;margin:0 0 14px;padding:20px 16px;
  border:2px solid #d7ad45;border-radius:18px;
  background:linear-gradient(145deg,#fffdf6,#fff8dc);
  box-shadow:0 8px 22px rgba(14,35,62,.08);text-align:center;
}
.completionHero:before,.completionHero:after{content:"";position:absolute;width:34px;height:34px;border-color:#d7ad45;opacity:.75}
.completionHero:before{left:8px;top:8px;border-left:3px solid;border-top:3px solid}
.completionHero:after{right:8px;bottom:8px;border-right:3px solid;border-bottom:3px solid}
.completionStars{color:#c69a27;font-size:18px;letter-spacing:7px;margin-bottom:4px}
.completionHeroTitle{font-size:28px;font-weight:1000;color:#0c2748;letter-spacing:1px}
.completionHeroLine{width:70%;height:2px;background:#d7ad45;margin:10px auto 14px;border-radius:999px}
.completionHeroGrid{display:grid;grid-template-columns:1fr auto;gap:14px;align-items:center;text-align:left;max-width:420px;margin:0 auto}
.completionHeroMeta{display:grid;gap:8px;font-weight:900;color:#1b2b40}
.completionHeroMetaRow{display:grid;grid-template-columns:82px 1fr;gap:8px}
.completionHeroMetaRow b{color:#0c2748}
.completionBigSeal{
  width:92px;height:92px;border-radius:50%;border:5px solid #c89d2d;
  box-shadow:inset 0 0 0 4px #0d2b50,inset 0 0 0 8px #f6e5a8;
  background:#0d2b50;color:#e7bc43;display:flex;align-items:center;justify-content:center;
  font-size:28px;font-weight:1000;
}
.completionDivision{margin-top:14px;color:#a77d20;font-size:9px;font-weight:900;letter-spacing:2px}
.completionCertBtn{
  width:100%;margin:12px 0 0;border:2px solid #d7ad45;border-radius:14px;padding:13px 16px;
  background:#0c2748;color:#fff;font-weight:1000;font-size:16px;
}
#completionCertificateModal{z-index:95}
#completionCertificateModal .modalCard{max-height:90vh;overflow:auto}
.certificatePaper{
  background:linear-gradient(145deg,#fffdf7,#fff8dc);border:3px double #c89d2d;
  border-radius:18px;padding:24px 18px;text-align:center;color:#0c2748;
}
.certificateKicker{color:#a77d20;font-size:11px;font-weight:1000;letter-spacing:2px}
.certificateTitle{font-size:32px;font-weight:1000;margin-top:8px}
.certificateSub{font-size:14px;font-weight:900;margin-top:4px}
.certificateName{font-size:24px;font-weight:1000;margin:22px 0 8px}
.certificateBody{font-size:13px;line-height:1.8;color:#34455b}
.certificateSeal{
  width:112px;height:112px;margin:22px auto 10px;border-radius:50%;border:5px solid #c89d2d;
  box-shadow:inset 0 0 0 4px #0d2b50,inset 0 0 0 8px #f6e5a8;background:#0d2b50;
  color:#e7bc43;display:flex;align-items:center;justify-content:center;font-size:32px;font-weight:1000;
}
.certificateDate{margin-top:14px;font-weight:900}
.finishedTrainingCard{margin-top:12px;padding:14px;display:flex;gap:12px;align-items:center}
.finishedTrainingCheck{width:42px;height:42px;border-radius:50%;background:#fff8dc;display:flex;align-items:center;justify-content:center;color:#c89d2d;font-size:24px;font-weight:1000;flex:0 0 auto}
#adminProgressModal{
  z-index:90;
  align-items:flex-end;
  background:rgba(9,24,43,.28);
  backdrop-filter:blur(2px);
}
#adminProgressModal .modalCard{
  width:100%;
  max-width:760px;
  max-height:92vh;
  margin:0 auto;
  border-radius:22px 22px 0 0;
  background:#f7f9fc;
  padding:14px;
  box-shadow:0 -12px 36px rgba(6,26,49,.18);
}
.adminProgressTop{
  position:sticky;top:0;z-index:3;
  background:#f7f9fc;
  padding-bottom:10px;
}
.adminProgressSummary{
  margin:0 0 10px;
  padding:11px 12px;
  border:1px solid #d7ad45;
  border-radius:13px;
  background:#fffdf7;
}
.adminProgressSummary .name{font-size:17px;font-weight:1000;color:#0d223c}
.adminProgressSummary .subrow{margin-top:3px;color:#6e7a8b;font-size:11px;font-weight:800}
.adminProgressSection{
  margin-top:10px;
  border:1px solid #d6dee8;
  border-radius:14px;
  overflow:hidden;
  background:#fff;
}
.adminProgressSectionTitle{
  padding:8px 10px;
  background:#eef3f8;
  font-size:12px;
  font-weight:1000;
  color:#0d223c;
  border-bottom:1px solid #d6dee8;
}
.adminProgressLedger{
  overflow-x:auto;
  -webkit-overflow-scrolling:touch;
  background:#fff;
}
.adminProgressTable{
  border-collapse:collapse;
  width:max-content;
  min-width:100%;
  table-layout:fixed;
}
.adminProgressTable th,.adminProgressTable td{
  border:1px solid #26313d;
  text-align:center;
  vertical-align:middle;
  padding:7px 5px;
}
.adminProgressTable th{
  width:82px;
  min-width:82px;
  background:#f6f8fb;
  font-weight:1000;
  color:#0d223c;
  font-size:12px;
}
.adminProgressTable td{
  width:112px;
  min-width:112px;
}
.adminProgressStamp{
  width:56px;height:56px;border-radius:50%;margin:0 auto;
  border:3px solid #d3a62f;
  box-shadow:inset 0 0 0 2px #0b2d56,inset 0 0 0 5px #fff5c9;
  display:flex;flex-direction:column;align-items:center;justify-content:center;
  color:#0b2d56;font-size:8px;font-weight:1000;line-height:1.02;background:#fffdf6;
}
.adminProgressStamp b{font-size:11px;color:#c99720}
.adminProgressPending{
  width:52px;height:52px;border-radius:50%;margin:0 auto;
  border:3px dashed #d7dee8;color:#a9b3c0;
  display:flex;align-items:center;justify-content:center;
  font-weight:1000;font-size:12px;
}
.adminProgressDate{font-size:9px;font-weight:900;color:#0d223c;margin-top:4px}
.adminProgressInstructor{
  font-size:8px;
  color:#758195;
  margin-top:2px;
  max-width:100px;
  overflow:hidden;
  text-overflow:ellipsis;
  white-space:nowrap;
  margin-left:auto;margin-right:auto;
}
.adminProgressItem{
  font-size:10px;
  font-weight:1000;
  line-height:1.3;
  color:#0d223c;
}
.adminProgressResult{font-size:9px;margin-top:4px;font-weight:900}
.adminProgressResult.pass{color:#16834c}
.adminProgressResult.fail{color:#b42318}
.traineeProgressCompact{
  margin-top:11px;
  padding-top:10px;
  border-top:1px solid #e4e9ef;
}
.traineeProgressCompact .bar{
  height:7px;background:#e5e7eb;border-radius:999px;overflow:hidden;margin-top:6px;
}
.traineeProgressCompact .fill{height:100%;background:#0b4fa3}
.traineeAdminDetails{
  margin-top:10px;
  border:1px solid #d2dce7;
  border-radius:12px;
  overflow:hidden;
  background:#f8fbff;
}
.traineeAdminDetails summary{
  list-style:none;
  cursor:pointer;
  padding:10px 11px;
  font-size:11px;
  font-weight:1000;
  color:#0d223c;
  display:flex;
  align-items:center;
  justify-content:space-between;
}
.traineeAdminDetails summary::-webkit-details-marker{display:none}
.traineeAdminDetails summary::after{content:"＋";font-size:17px;color:#748195}
.traineeAdminDetails[open] summary::after{content:"−"}
.traineeAdminDetailsBody{padding:0 10px 10px}

.orientationActionCard{
  margin-top:7px;
  padding:10px;
  border:2px solid #d7ad45;
  border-radius:12px;
  background:#fffdf7;
}
.orientationActionCard.done{
  border-color:#72b68c;
  background:#f1fbf5;
}
.orientationActionHead{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:8px;
}
.orientationActionTitle{
  font-size:12px;
  font-weight:1000;
}
.orientationState{
  display:inline-flex;
  align-items:center;
  border-radius:999px;
  padding:4px 8px;
  font-size:9px;
  font-weight:1000;
  white-space:nowrap;
  background:#fff0d2;
  color:#8b5a00;
}
.orientationActionCard.done .orientationState{
  background:#dff4e7;
  color:#13713b;
}
.orientationHelp{
  margin-top:5px;
  color:#66758a;
  font-size:9px;
  line-height:1.45;
}
.orientationMainBtn{
  width:100%;
  margin-top:7px;
  min-height:40px;
  font-size:12px;
}
.orientationResetBtn{
  width:100%;
  margin-top:7px;
}
.traineeAdminActions{
  display:grid;
  grid-template-columns:1fr 1fr;
  gap:7px;
  margin-top:9px;
}
.traineeAdminDanger{
  margin-top:9px;
  padding-top:9px;
  border-top:1px solid #eceff3;
  text-align:right;
}
.traineeAdminDanger .btn{font-size:10px;padding:7px 9px}
.transferStartBox{
  margin-top:12px;padding:11px;border:1px solid #b8c9dd;border-radius:13px;background:#f7fbff;
}
.transferStartTitle{font-size:13px;font-weight:1000;color:#0d223c}
.transferStartGrid{display:grid;grid-template-columns:1fr 145px;gap:8px;margin-top:8px}
.transferStartGrid select,.transferStartGrid input{margin:0;min-width:0}
.transferStartBtn{width:100%;margin-top:8px}
@media(max-width:430px){
 .transferStartGrid{grid-template-columns:1fr}
}

.adminProgressSwipe{
  padding:8px 10px;
  font-size:10px;
  color:#7a8798;
  font-weight:800;
  background:#fff;
}
@media(max-width:430px){
  #adminProgressModal .modalCard{padding:10px}
  .adminProgressTable th{width:76px;min-width:76px}
  .adminProgressTable td{width:106px;min-width:106px}
}

@media(max-width:430px){
 .completionHeroGrid{grid-template-columns:1fr 80px;gap:10px}
 .completionBigSeal{width:76px;height:76px;font-size:23px}
 .completionHeroTitle{font-size:25px}
 .completionHeroMetaRow{grid-template-columns:76px 1fr;font-size:13px}
}

.adminStatusButtons{
  display:grid;
  grid-template-columns:repeat(5,minmax(0,1fr));
  gap:7px;
  margin-top:6px;
}
.adminStatusBtn{
  border:1px solid #cfd8e4;
  background:#fff;
  color:#23384f;
  border-radius:11px;
  min-height:44px;
  padding:8px 6px;
  font-size:11px;
  font-weight:900;
}
.adminStatusBtn.active[data-status="reserved"]{background:#0a2b50;color:#fff;border-color:#0a2b50}
.adminStatusBtn.active[data-status="completed"]{background:#16834c;color:#fff;border-color:#16834c}
.adminStatusBtn.active[data-status="absent"]{background:#b42318;color:#fff;border-color:#b42318}
.adminStatusBtn.active[data-status="cancelled"]{background:#5b6470;color:#fff;border-color:#5b6470}
.adminStatusBtn.active[data-status="retake"]{background:#9a6700;color:#fff;border-color:#9a6700}
.finalExamBox{margin-top:12px;padding:12px;border:1px solid #d7ad45;border-radius:14px;background:#fffaf0}
.finalExamTitle{font-size:14px;font-weight:1000;color:#0d223c}
.finalExamButtons{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:9px}
.finalExamBtn{min-height:46px;border-radius:12px;border:1px solid #cfd8e4;background:#fff;font-weight:1000}
.finalExamBtn.pass.active{background:#16834c;color:#fff;border-color:#16834c}
.finalExamBtn.fail.active{background:#b42318;color:#fff;border-color:#b42318}
.finalExamScore{margin-top:10px}



.completedAdminBox{margin-top:14px;background:#fff;border:1px solid #d8e0ea;border-radius:15px;padding:12px;box-shadow:0 2px 7px rgba(10,34,61,.05)}
.historyFold>summary{cursor:pointer;list-style:none;margin-bottom:0;display:flex;align-items:center;gap:8px}.historyFold>summary::-webkit-details-marker{display:none}.historyFold>summary::before{content:"▸";color:#64748b}.historyFold[open]>summary::before{content:"▾"}.historyFold[open]>summary{margin-bottom:8px}.historyFold .completedAdminTitle{flex:1}.historyFold .completedAdminBox{margin-top:8px;padding:9px;box-shadow:none}
.completedAdminHead{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:8px}
.completedAdminTitle{font-size:16px;font-weight:950;color:#0d223c}
.completedAdminCount{min-width:30px;padding:5px 9px;border-radius:999px;text-align:center;background:#eef8f1;color:#187a42;border:1px solid #c6e7d2;font-size:11px;font-weight:950}
.completedHistoryRow{padding:10px 2px;border-bottom:1px solid #e7ebf0}.completedHistoryRow:last-child{border-bottom:0}
.completedHistoryRow .name{font-size:12px;font-weight:900;color:#0d223c}.completedHistoryRow .meta{font-size:10px;line-height:1.45;color:#687689;margin-top:4px}
.instructorRanking{display:grid;gap:7px;margin-top:9px}
.instructorRankRow{display:grid;grid-template-columns:34px minmax(0,1fr) 62px;gap:8px;align-items:center;padding:9px;border:1px solid #e0e6ee;border-radius:11px}
.instructorRankNo{width:27px;height:27px;border-radius:50%;display:flex;align-items:center;justify-content:center;background:#f1f4f8;font-size:11px;font-weight:950}
.instructorRankRow:nth-child(1) .instructorRankNo{background:#f7e6a7;color:#6e5200}.instructorRankRow:nth-child(2) .instructorRankNo{background:#e8edf3;color:#52606f}.instructorRankRow:nth-child(3) .instructorRankNo{background:#efd5bf;color:#7a3f18}
.instructorRankName{font-size:12px;font-weight:900;color:#0d223c;word-break:break-word}.instructorRankCount{text-align:right;font-size:11px;font-weight:950;color:#0a2b50}

<style>
#adminProgressModal{align-items:flex-end;overflow:hidden;overscroll-behavior:contain}
#adminProgressModal .modalCard{
  width:min(100%,760px);
  max-height:calc(100vh - 16px);
  max-height:calc(100dvh - 16px);
  overflow-y:auto;
  overflow-x:hidden;
  -webkit-overflow-scrolling:touch;
  overscroll-behavior-y:contain;
  touch-action:pan-y;
  padding-bottom:calc(28px + env(safe-area-inset-bottom));
}
#adminProgressModal .adminProgressTop{
  position:sticky;top:0;z-index:20;background:#f7f9fc;padding-bottom:10px
}
#adminProgressModal #adminProgressBody{min-height:0;overflow:visible}
#adminProgressModal .progressUndoBtn{pointer-events:auto!important;cursor:pointer}
#adminProgressModal .progressUndoListBtn{pointer-events:auto!important;touch-action:manipulation;cursor:pointer}
.adminProgressRevokePanel{
  margin:12px 0 16px;padding:12px;border:1px solid #e3bc62;border-radius:14px;background:#fffaf0
}
.adminProgressRevokeTitle{font-size:14px;font-weight:1000;color:#7b5600}
.adminProgressRevokeHelp{font-size:11px;color:#6f7480;margin:4px 0 9px}
.adminProgressRevokePanel .progressUndoListBtn{
  width:100%;display:flex;justify-content:space-between;align-items:center;gap:10px;
  border:1px solid #e4b3ae;background:#fff;border-radius:10px;padding:11px 12px;margin-top:7px;
  color:#1c2c40;font-weight:900;text-align:left
}
.adminProgressRevokePanel .progressUndoListBtn b{
  color:#a62a20;font-size:11px;white-space:nowrap
}
.adminProgressCompletePanel{
  margin:12px 0 16px;padding:12px;border:1px solid #9fb9d2;border-radius:14px;background:#f5f9fd
}
.adminProgressCompleteTitle{font-size:14px;font-weight:1000;color:#173a5b}
.adminProgressCompleteHelp{font-size:11px;color:#6f7480;margin:4px 0 9px}
.progressCompleteRow{
  background:#fff;border:1px solid #dce5ee;border-radius:11px;padding:10px;margin-top:8px
}
.progressCompleteName{font-size:12px;font-weight:1000;color:#17304c;margin-bottom:7px}
.progressCompleteRow select,.progressCompleteRow input{width:100%;margin-top:6px}
.progressCompleteBtn{
  width:100%;margin-top:7px;padding:10px 9px;border:1px solid #315f89;border-radius:9px;
  background:#0c3155;color:#fff;font-size:11px;font-weight:1000;
  pointer-events:auto!important;touch-action:manipulation;cursor:pointer
}



.quarterHourTimeSelect{
  width:100%;
  min-height:44px;
  border:1px solid #cbd5e1;
  border-radius:10px;
  background:#fff;
  color:#0f203d;
  font-weight:800;
}

.availabilityWeekdays{display:grid;grid-template-columns:repeat(7,1fr);gap:4px}
.availabilityWeekdays label{display:flex;align-items:center;justify-content:center;gap:2px;min-height:34px;border:1px solid #d8e0ea;border-radius:8px;background:#fff;font-size:10px;font-weight:900}
.availabilityWeekdays input{width:auto;margin:0}
.availabilityRow{padding:8px 0;border-bottom:1px solid #edf1f5}
.availabilityRow:last-child{border-bottom:0}
.availabilityDate{font-size:10px;font-weight:1000}
.availabilityMeta{margin-top:2px;font-size:9px;color:#64748b}

.availabilityModeTabs{display:grid;grid-template-columns:1fr 1fr;gap:6px}
.availabilitySlotButtons{display:grid;grid-template-columns:repeat(4,1fr);gap:5px}
.availabilitySlotBtn{
  border:1px solid #cbd5e1;background:#fff;color:#0f203d;
  border-radius:9px;padding:9px 4px;font-size:11px;font-weight:900;
}
.availabilitySlotBtn.selected{background:#0f2f57;color:#fff;border-color:#0f2f57}
@media(max-width:420px){.availabilitySlotButtons{grid-template-columns:repeat(3,1fr)}}

#adminView .dashboard163{padding:10px;margin:8px 0;background:#f5f7fa;border:1px solid #d5dfeb;border-radius:14px}
#adminView .dashboard163 .adminCommandHead{display:flex;align-items:center;gap:6px;margin-bottom:8px;flex-wrap:wrap}
#adminView .dashboard163 .adminCommandTitle{font-size:14px!important;flex:1;min-width:125px}
#adminView .dashClock163{text-align:right;font-size:10px;color:#53677e;font-weight:700;white-space:nowrap}
#adminView .dashboard163 .adminCommandHead .btn{min-height:36px!important;padding:6px 9px!important;white-space:nowrap}
#adminView .dashboard163 .adminDashGrid{gap:6px!important}
#adminView .dashboard163 .adminDashTile{padding:8px 5px!important;border-radius:10px!important;min-height:0!important;text-align:left}
#adminView .dashboard163 .adminDashTile .label{display:flex;align-items:center;gap:4px;font-size:11px!important;white-space:nowrap}
#adminView .dashboard163 .adminDashTile .num{font-size:24px!important;margin-top:3px!important}
#adminView .dashboard163 .adminDashTile .hint{display:none}
#adminView .dashboard163 svg,#adminView .dashMenu163 svg{width:17px;height:17px;flex:none;color:#315a82}
/* v3.16.4: override legacy dashboard sizing */
#adminView .dashboard163 .adminCommandHead{display:grid!important;grid-template-columns:minmax(0,1fr) auto!important;align-items:center!important;gap:5px 8px!important}
#adminView .dashboard163 .adminCommandTitle{min-width:0!important;line-height:1.3!important}
#adminView .dashboard163 .adminCommandHead .btn{grid-column:2;justify-self:end;width:auto!important;min-width:44px!important;height:32px!important;min-height:32px!important;font-size:11px!important}
#adminView .dashboard163 .adminDashGrid{grid-template-columns:repeat(3,minmax(0,1fr))!important;width:100%!important}
#adminView .dashboard163 .adminDashTile{height:auto!important;min-height:64px!important;width:100%!important;overflow:visible!important;gap:3px!important;justify-content:center!important;align-items:center!important}
#adminView .dashboard163 .adminDashTile .label{display:flex!important;visibility:visible!important;opacity:1!important;justify-content:center!important;flex-shrink:0!important;height:auto!important;min-height:15px!important;line-height:1.35!important;overflow:visible!important;color:#53677e!important;font-size:11px!important}
#adminView .dashboard163 .adminDashTile .label svg{width:13px;height:13px}
#adminView .dashboard163 .adminDashTile .num{flex-shrink:0!important;line-height:1.1!important;margin:0!important}
@media(max-width:360px){#adminView .dashboard163 .adminDashTile .label svg{display:none}}
#adminView .dashMenu163{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px!important;margin:8px 0 12px!important}
#adminView .dashGroup163{grid-column:1/-1;display:flex;align-items:center;gap:8px;font-size:11px;font-weight:900;color:#53677e;margin-top:5px}
#adminView .dashGroup163:after{content:'';height:1px;background:#d5dfeb;flex:1}
#adminView .dashMenu163 .btn{display:flex;align-items:center;justify-content:flex-start;gap:7px;min-height:44px!important;padding:8px 9px!important;font-size:12px!important;border-radius:10px!important;text-align:left}
#adminView .dashMenu163 .btn.dark svg{color:#e1c16a}
#adminView #reservationControlList .empty{padding:18px 10px;min-height:0;margin:8px 0;background:#fff;border:1px solid #d5dfeb;border-radius:12px;font-size:13px}
#adminView #reservationsSection > .card .btn{white-space:nowrap;min-width:48px}

/* 3.16.6 trainee portal only */
#traineeApp .header{background:#102b46!important;border-radius:14px!important;padding:14px!important;color:white!important}
#traineeApp .header .brand{color:white!important;font-size:22px!important}
#traineeApp .header .badge{color:#102b46!important;background:#e5c66d!important;text-shadow:none!important;opacity:1!important}
#traineeApp .portalProgress,#traineeApp .portalLedger{margin:4px 0!important}
#traineeApp .portalProgress #trainingLimitNotice{margin:8px 0 0!important;padding:8px!important;box-shadow:none!important}
#traineeApp .currentTimeBar{display:none!important}
#traineeApp .compactUserRow{background:white;border:1px solid #d5dfeb;border-radius:12px;padding:12px!important;margin:8px 0!important}
#traineeApp .compactUserName{font-size:16px!important}
#traineeApp .dashboardProgressHead{display:none!important}
#traineeApp .portalProgress{background:white;border:1px solid #d5dfeb;border-radius:12px;padding:12px;color:#102b46;margin:8px 0;font-size:12px}
#traineeApp .portalProgress strong{font-size:24px}
#traineeApp .portalProgress progress{display:block;width:100%;height:10px;margin:9px 0;accent-color:#b89540;border:0;border-radius:10px;overflow:hidden}
#traineeApp .portalProgress progress::-webkit-progress-bar{background:#e2e8f0}
#traineeApp .portalProgress progress::-webkit-progress-value{background:#b89540}
#traineeApp .portalLedger{background:white;border:1px solid #d5dfeb;border-radius:12px;padding:10px;margin:8px 0;min-width:0}
#traineeApp .portalLedger summary{cursor:pointer;font-weight:800;color:#102b46;font-size:13px}
#traineeApp .portalLedger .ledgerScroll{margin-top:10px;max-width:100%;overflow-x:auto}
#traineeApp .historyLauncher{display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px!important}
#traineeApp .historyLauncher .btn{width:100%;min-width:0;white-space:normal;font-size:12px!important;min-height:44px}
#traineeApp #trainingLimitNotice[hidden]{display:none!important}
#traineeApp #list .profileCard{border:1px solid #d5dfeb;border-radius:12px;padding:14px!important}
#traineeApp #list .profileCard .between{flex-wrap:wrap;gap:8px}
#traineeApp #list .bookingBtn{width:100%;min-height:44px}
#traineeApp .portalReservation{background:#edf6f1;color:#185b42;border-radius:8px;padding:10px;margin-top:8px;font-size:13px;line-height:1.6}


#traineeSection .traineeCounts168{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:10px 0}
#traineeSection .traineeCounts168>div{background:white;border:1px solid #d7e0eb;border-radius:12px;padding:10px 3px;text-align:center;color:#102b46}
#traineeSection .traineeCounts168 b{display:block;font-size:23px}#traineeSection .traineeCounts168 span{font-size:11px}#traineeSection .traineeCounts168 .urgent{color:#956600}#traineeSection .traineeCounts168 .expired{color:#a7372d}
#traineeSection .traineeControls168{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:8px 0}#traineeSection .traineeControls168 select{width:100%;min-width:0;font-size:13px}
#traineeSection .traineeCard{padding:13px!important;border-left:1px solid #d7e0eb!important;border-radius:14px!important;margin:10px 0!important}
#traineeSection .traineeCompactHead{grid-template-columns:38px minmax(0,1fr) auto!important;gap:9px!important}
#traineeSection .traineeCompactAvatar{width:38px!important;height:38px!important;font-size:17px!important}
#traineeSection .traineeCompactName{font-size:16px!important;white-space:normal!important;overflow-wrap:anywhere}
#traineeSection .traineeCompactId{font-size:11px!important}#traineeSection .traineeCompactProgress b{font-size:16px!important}#traineeSection .traineeCompactPct{font-size:12px!important}
#traineeSection .traineeCompactSub{margin-top:10px!important;align-items:start!important;gap:8px!important}
#traineeSection .traineeCompactNext{background:#f4f6f9;padding:8px;border-radius:8px;font-size:12px!important;white-space:normal!important;color:#102b46!important;line-height:1.5}
#traineeSection .traineeCompactNext small{display:block;color:#64748b;font-size:10px}
#traineeSection .traineeCompactDeadline{font-size:12px!important;padding:5px 0}#traineeSection .traineeCompactBar{height:8px!important;margin:9px 0!important}#traineeSection .traineeCompactBar .fill{height:100%!important;background:#315a82!important;display:block!important}
#traineeSection .traineeCompactStatuses span{font-size:10px!important;padding:3px 6px!important}
#traineeSection .traineeCompactDetails summary{font-size:13px!important;min-height:36px!important;padding:9px!important}

#traineeApp .portalAccount191{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:12px 0!important}
#traineeApp .portalAccountIdentity191{flex:1 1 100px;min-width:0;overflow-wrap:anywhere}
#traineeApp .portalAccountActions191{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}
#traineeApp .portalAccountActions191 .btn{min-height:40px;font-size:12px!important;padding:8px 10px!important;white-space:nowrap}
#traineeApp .portalManual191{display:flex;align-items:center;gap:12px;background:#fff;border:1px solid #d5dfeb;border-radius:12px;padding:12px;margin:0 0 16px;color:#102b46;text-decoration:none;box-sizing:border-box;width:100%}
#traineeApp .portalManualIcon191{display:grid;place-items:center;background:#102b46;color:white;border-radius:10px;width:48px;height:48px;flex:0 0 48px}
#traineeApp .portalManualText191{display:flex;flex-direction:column;gap:4px;min-width:0;flex:1}
#traineeApp .portalManualText191 strong{font-size:16px;line-height:1.4}
#traineeApp .portalManualText191 small{font-size:12px;color:#526579;line-height:1.5;overflow-wrap:anywhere}
#traineeApp .portalManualArrow191{font-size:26px;color:#64748b;line-height:1}
#traineeApp .portalManual191:focus-visible{outline:3px solid #b89540;outline-offset:2px}

.courseManual325{display:block;background:#fff;border:1px solid #c6d6e7;border-radius:12px;margin:10px 0;overflow:hidden;color:#142c46}
.courseManual325>summary{list-style:none;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:13px 14px;cursor:pointer;min-height:54px;text-align:left;background:#edf4fb}
.courseManual325>summary::-webkit-details-marker{display:none}
.courseManual325>summary>span:first-child{min-width:0}
.courseManual325>summary strong{display:block;font-weight:800;font-size:14px;line-height:1.5;overflow-wrap:anywhere}
.courseManual325>summary small{display:block;font-size:12px;line-height:1.5;color:#536b83;margin-top:3px}
.courseManualChevron325{flex-shrink:0;color:#325d87;font-size:26px;line-height:1;transform:rotate(90deg)}
.courseManual325[open]>summary .courseManualChevron325{transform:rotate(-90deg)}
.courseManual325>summary:focus-visible{outline:3px solid #b89540;outline-offset:-3px}
.courseManualContent325{padding:2px 14px 14px;line-height:1.65;font-size:14px;text-align:left;overflow-wrap:anywhere}
.courseManualContent325 section{padding-top:12px;margin-top:12px;border-top:1px solid #dfe7ef}
.courseManualContent325 section:first-child{border-top:0;margin-top:0}
.courseManualContent325 h4{font-size:14px;font-weight:800;margin:0 0 6px;color:#173d67}
.courseManualContent325 ul,.courseManualContent325 ol{padding-left:20px;margin:0;line-height:1.65}
.courseManualContent325 section>p{margin:0 0 6px}
.courseManualContent325 section>ul+p{margin:8px 0 0}
.courseManualImportant325 ul{margin-top:6px}
.courseManualEmphasis325{color:#b42318}
.courseManualContent325 li+li{margin-top:5px}
.courseManualContent325 code{color:#173d67;background:#eef3f8;padding:1px 4px;border-radius:4px;font-size:inherit}
.courseManualImportant325{margin-top:10px;background:#fff3f1;border-left:3px solid #b42318;border-radius:6px;padding:9px 11px;color:#8f241b}
.courseManualImportant325 p{margin:5px 0 0;font-size:13px}
.courseManualInstructor325{font-size:12px;color:#315778;background:#f5f9fd;padding:9px 14px;border-top:1px solid #dbe4ee}
</style></head><body>${body}<script>${script}</script></body></html>`, {headers:{"content-type":"text/html; charset=utf-8"}});


const LANDING_BODY = `
<div class="wrap" style="max-width:620px">
  <div class="header" style="margin-top:35px">
    <span class="badge">LOMITA POLICE DEPARTMENT</span>
    <div class="brand">警察研修管理システム</div>
    <div class="sub">利用する画面を選択してください</div>
  </div>

  <div class="card" style="padding:20px">
    <div class="title">研修生用</div>
    <div class="sub" style="margin:7px 0 16px">研修予定の確認・参加申請はこちら</div>
    <a href="/trainee" class="btn primary" style="display:block;text-align:center;width:100%">研修生画面を開く</a>
  </div>

  <div class="card" style="padding:20px">
    <div class="title">管理者用</div>
    <div class="sub" style="margin:7px 0 16px">研修作成・申請承認・受講状況の管理</div>
    <a href="/admin" class="btn dark" style="display:block;text-align:center;width:100%">管理画面を開く</a>
  </div>
</div>`;

const PUBLIC_BODY = `
<div class="wrap" id="traineeApp">
  <div class="header">
    <div class="between">
      <div><span class="badge">LOMITA POLICE / TRAINEE PORTAL</span><div class="brand">研修生ポータル</div><div class="sub">研修申請・承認状況・受講履歴</div><div class="sub" style="margin-top:6px;opacity:.78">Version ${APP_VERSION}</div></div>
      <a class="btn small" href="/" onclick="window.location.href='/';return false">トップへ</a>
    </div>
  </div>

 <div class="currentTimeBar">
  <div class="currentTimeLabel">JST</div>
  <div>
    <div id="traineeCurrentTime" class="currentTimeClock">--:--:--</div>
    <div id="traineeCurrentDate" class="currentTimeDate">----/--/--</div>
  </div>
</div>

<div id="authView">
    <div class="card">
      <div class="title">研修生ログイン</div>
      <div class="sub" style="margin:6px 0 14px">Discordアカウントでログインしてください。</div>
      <div id="discordLoginMsg" class="notice" style="margin-bottom:12px">Discord連携を確認しています...</div>
      <a id="discordTraineeLoginBtn" href="/auth/discord" class="btn primary" style="display:block;text-align:center;width:100%">Discordでログイン</a>
      <div class="sub" style="margin-top:12px;text-align:center">ログイン状態はこの端末で12時間保持されます。</div>
    </div>
  </div>

  <div id="loggedInView" style="display:none">
    <div class="compactUserRow portalAccount191">
      <div class="portalAccountIdentity191"><div id="portalPlayerName191" class="compactUserName">読み込み中…</div><div class="compactUserSub">ログイン中</div></div>
      <div class="portalAccountActions191"><button class="btn small" type="button" onclick="editPlayerName()">名前変更</button><button id="traineeLogoutBtn" class="btn small" type="button" onclick="traineeLogout()">ログアウト</button></div>
    </div>
    <a class="portalManual191" href="/video-manual"><span class="portalManualIcon191" aria-hidden="true"><svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="m10 8 6 4-6 4z" fill="currentColor" stroke="none"/></svg></span><span class="portalManualText191"><strong>動画マニュアル</strong><small>操作方法や困ったときの確認はこちら</small></span><span class="portalManualArrow191" aria-hidden="true">›</span></a>
    <div class="section">研修記録</div>
    <div id="mySummary"></div>
    <div id="trainingLimitNotice" class="trainingLimitNotice">
      <div class="trainingLimitTitle">⚠️ 研修修了期限</div>
      <div id="trainingLimitText">オリエンテーション実施後、30日以内に全研修を修了してください。</div>
    </div>
    <div class="historyLauncher" style="display:flex;gap:8px;flex-wrap:wrap">
  <button id="openHistoryBtn" class="btn small" type="button">▤ 申請・受講履歴</button>
  <button id="openSurveyBtn" class="btn small primary" type="button" onclick="openSurveyModal()">
    ✎ アンケート回答 <span id="surveyPendingBadge" class="pill" style="margin-left:4px">0</span>
  </button>
</div>

<div id="playerNameRequiredModal" class="modal">
  <div class="modalCard">
    <span class="badge">FIRST LOGIN</span>
    <div class="title">プレイヤー名を登録してください</div>
    <div class="sub" style="margin-top:6px">研修記録に表示するゲーム内のプレイヤー名を入力してください。</div>
    <div style="margin-top:8px">
      <input id="playerNameRequiredInput" maxlength="40" placeholder="例：Vip Tonakai">
    </div>
    <button class="btn primary" type="button" style="width:100%;margin-top:10px" onclick="saveRequiredPlayerName()">登録して開始</button>
    <div id="playerNameRequiredMsg" class="sub" style="margin-top:8px"></div>
  </div>
</div>

<div id="policyModal" class="modal"><div class="sheet">
  <button id="closePolicyBtn" class="btn small" style="float:right" type="button" onclick="closeTrainingPolicy()">閉じる</button>
  <div class="title">研修ポリシー</div>
  <div id="policyBody" style="white-space:pre-wrap;line-height:1.75;margin-top:14px">読み込み中...</div>
</div></div>
<div id="completionCertificateModal" class="modal">
  <div class="modalCard">
    <div class="between">
      <div><div class="title">研修修了証</div><div class="sub">CERTIFICATE OF COMPLETION</div></div>
      <button type="button" class="btn small" onclick="closeCompletionCertificate()">閉じる</button>
    </div>
    <div id="completionCertificateBody" style="margin-top:8px"></div>
  </div>
</div>
<div id="surveyModal" class="modal">
  <div class="modalCard">
    <div class="between">
      <div>
        <div class="title">アンケート回答</div>
        <div class="sub">受講済み研修への評価をお願いします。</div>
      </div>
      <button class="btn small" type="button" onclick="closeSurveyModal()">閉じる</button>
    </div>
    <div id="surveyList" style="margin-top:8px"></div>
  </div>
</div>
<div id="historyModal" class="modal">
  <div class="modalCard">
    <div class="between">
      <div>
        <div class="title">申請・受講履歴</div>
        <div class="sub">過去の申請・予約・受講履歴</div>
      </div>
      <button id="closeHistoryBtn" class="btn small" type="button">閉じる</button>
    </div>
    <div id="myHistory" style="margin-top:8px"></div>
  </div>
</div>
    <div id="msg"></div>
    <div class="section">次に受ける研修・予約状況</div>
    <div id="list"><div class="empty">読み込み中...</div></div>
  </div>
</div>

<div id="booking" class="modal"><div class="sheet">
  <button class="btn small" style="float:right" onclick="closeBooking()">閉じる</button>
  <div class="title" id="bookTitle">研修申請</div>
  <div class="sub" style="margin-top:4px">申請後、管理者が担当教官を選んで承認します。</div><div class="sub" style="margin-top:4px">日付を選ぶと、その日の登録済み空き時間を表示します。登録外の時間も申請できますが、確実に受講できるわけではありません。</div>
  <div id="bookingMsg"></div>
  <div style="margin-top:8px">
    <div style="font-weight:900;margin-bottom:4px">第1希望 <span style="color:#b42318;font-size:12px">必須</span></div>
    <div class="grid" style="grid-template-columns:1.35fr 1fr;gap:8px">
      <div class="field" style="margin:0"><label style="font-size:11px">日付</label><input id="preferredDate" type="date" required style="min-height:44px;font-size:15px;padding:9px 10px"></div>
      <div class="field" style="margin:0"><label style="font-size:11px">時間</label><select id="preferredTime" class="quarterHourTimeSelect" style="min-height:44px;font-size:15px;padding:9px 10px"><option value="">選択</option><option value="00:00">00:00</option><option value="00:15">00:15</option><option value="00:30">00:30</option><option value="00:45">00:45</option><option value="01:00">01:00</option><option value="01:15">01:15</option><option value="01:30">01:30</option><option value="01:45">01:45</option><option value="02:00">02:00</option><option value="02:15">02:15</option><option value="02:30">02:30</option><option value="02:45">02:45</option><option value="03:00">03:00</option><option value="03:15">03:15</option><option value="03:30">03:30</option><option value="03:45">03:45</option><option value="04:00">04:00</option><option value="04:15">04:15</option><option value="04:30">04:30</option><option value="04:45">04:45</option><option value="05:00">05:00</option><option value="05:15">05:15</option><option value="05:30">05:30</option><option value="05:45">05:45</option><option value="06:00">06:00</option><option value="06:15">06:15</option><option value="06:30">06:30</option><option value="06:45">06:45</option><option value="07:00">07:00</option><option value="07:15">07:15</option><option value="07:30">07:30</option><option value="07:45">07:45</option><option value="08:00">08:00</option><option value="08:15">08:15</option><option value="08:30">08:30</option><option value="08:45">08:45</option><option value="09:00">09:00</option><option value="09:15">09:15</option><option value="09:30">09:30</option><option value="09:45">09:45</option><option value="10:00">10:00</option><option value="10:15">10:15</option><option value="10:30">10:30</option><option value="10:45">10:45</option><option value="11:00">11:00</option><option value="11:15">11:15</option><option value="11:30">11:30</option><option value="11:45">11:45</option><option value="12:00">12:00</option><option value="12:15">12:15</option><option value="12:30">12:30</option><option value="12:45">12:45</option><option value="13:00">13:00</option><option value="13:15">13:15</option><option value="13:30">13:30</option><option value="13:45">13:45</option><option value="14:00">14:00</option><option value="14:15">14:15</option><option value="14:30">14:30</option><option value="14:45">14:45</option><option value="15:00">15:00</option><option value="15:15">15:15</option><option value="15:30">15:30</option><option value="15:45">15:45</option><option value="16:00">16:00</option><option value="16:15">16:15</option><option value="16:30">16:30</option><option value="16:45">16:45</option><option value="17:00">17:00</option><option value="17:15">17:15</option><option value="17:30">17:30</option><option value="17:45">17:45</option><option value="18:00">18:00</option><option value="18:15">18:15</option><option value="18:30">18:30</option><option value="18:45">18:45</option><option value="19:00">19:00</option><option value="19:15">19:15</option><option value="19:30">19:30</option><option value="19:45">19:45</option><option value="20:00">20:00</option><option value="20:15">20:15</option><option value="20:30">20:30</option><option value="20:45">20:45</option><option value="21:00">21:00</option><option value="21:15">21:15</option><option value="21:30">21:30</option><option value="21:45">21:45</option><option value="22:00">22:00</option><option value="22:15">22:15</option><option value="22:30">22:30</option><option value="22:45">22:45</option><option value="23:00">23:00</option><option value="23:15">23:15</option><option value="23:30">23:30</option><option value="23:45">23:45</option></select></div><div id="availabilityHint1" class="sub" style="grid-column:1/-1;margin-top:-2px;font-size:11px"></div>
    </div>
  </div>
  <div style="margin-top:7px;padding-top:7px;border-top:1px solid #e5e7eb">
    <div style="font-weight:900;margin-bottom:4px">第2希望 <span class="sub" style="font-size:11px">任意</span></div>
    <div class="grid" style="grid-template-columns:1.35fr 1fr;gap:8px">
      <div class="field" style="margin:0"><label style="font-size:11px">日付</label><input id="preferredDate2" type="date" style="min-height:44px;font-size:15px;padding:9px 10px"></div>
      <div class="field" style="margin:0"><label style="font-size:11px">時間</label><select id="preferredTime2" class="quarterHourTimeSelect" style="min-height:44px;font-size:15px;padding:9px 10px"><option value="">選択</option><option value="00:00">00:00</option><option value="00:15">00:15</option><option value="00:30">00:30</option><option value="00:45">00:45</option><option value="01:00">01:00</option><option value="01:15">01:15</option><option value="01:30">01:30</option><option value="01:45">01:45</option><option value="02:00">02:00</option><option value="02:15">02:15</option><option value="02:30">02:30</option><option value="02:45">02:45</option><option value="03:00">03:00</option><option value="03:15">03:15</option><option value="03:30">03:30</option><option value="03:45">03:45</option><option value="04:00">04:00</option><option value="04:15">04:15</option><option value="04:30">04:30</option><option value="04:45">04:45</option><option value="05:00">05:00</option><option value="05:15">05:15</option><option value="05:30">05:30</option><option value="05:45">05:45</option><option value="06:00">06:00</option><option value="06:15">06:15</option><option value="06:30">06:30</option><option value="06:45">06:45</option><option value="07:00">07:00</option><option value="07:15">07:15</option><option value="07:30">07:30</option><option value="07:45">07:45</option><option value="08:00">08:00</option><option value="08:15">08:15</option><option value="08:30">08:30</option><option value="08:45">08:45</option><option value="09:00">09:00</option><option value="09:15">09:15</option><option value="09:30">09:30</option><option value="09:45">09:45</option><option value="10:00">10:00</option><option value="10:15">10:15</option><option value="10:30">10:30</option><option value="10:45">10:45</option><option value="11:00">11:00</option><option value="11:15">11:15</option><option value="11:30">11:30</option><option value="11:45">11:45</option><option value="12:00">12:00</option><option value="12:15">12:15</option><option value="12:30">12:30</option><option value="12:45">12:45</option><option value="13:00">13:00</option><option value="13:15">13:15</option><option value="13:30">13:30</option><option value="13:45">13:45</option><option value="14:00">14:00</option><option value="14:15">14:15</option><option value="14:30">14:30</option><option value="14:45">14:45</option><option value="15:00">15:00</option><option value="15:15">15:15</option><option value="15:30">15:30</option><option value="15:45">15:45</option><option value="16:00">16:00</option><option value="16:15">16:15</option><option value="16:30">16:30</option><option value="16:45">16:45</option><option value="17:00">17:00</option><option value="17:15">17:15</option><option value="17:30">17:30</option><option value="17:45">17:45</option><option value="18:00">18:00</option><option value="18:15">18:15</option><option value="18:30">18:30</option><option value="18:45">18:45</option><option value="19:00">19:00</option><option value="19:15">19:15</option><option value="19:30">19:30</option><option value="19:45">19:45</option><option value="20:00">20:00</option><option value="20:15">20:15</option><option value="20:30">20:30</option><option value="20:45">20:45</option><option value="21:00">21:00</option><option value="21:15">21:15</option><option value="21:30">21:30</option><option value="21:45">21:45</option><option value="22:00">22:00</option><option value="22:15">22:15</option><option value="22:30">22:30</option><option value="22:45">22:45</option><option value="23:00">23:00</option><option value="23:15">23:15</option><option value="23:30">23:30</option><option value="23:45">23:45</option></select></div><div id="availabilityHint2" class="sub" style="grid-column:1/-1;margin-top:-2px;font-size:11px"></div>
    </div>
  </div>
  <div style="margin-top:7px;padding-top:7px;border-top:1px solid #e5e7eb">
    <div style="font-weight:900;margin-bottom:4px">第3希望 <span class="sub" style="font-size:11px">任意</span></div>
    <div class="grid" style="grid-template-columns:1.35fr 1fr;gap:8px">
      <div class="field" style="margin:0"><label style="font-size:11px">日付</label><input id="preferredDate3" type="date" style="min-height:44px;font-size:15px;padding:9px 10px"></div>
      <div class="field" style="margin:0"><label style="font-size:11px">時間</label><select id="preferredTime3" class="quarterHourTimeSelect" style="min-height:44px;font-size:15px;padding:9px 10px"><option value="">選択</option><option value="00:00">00:00</option><option value="00:15">00:15</option><option value="00:30">00:30</option><option value="00:45">00:45</option><option value="01:00">01:00</option><option value="01:15">01:15</option><option value="01:30">01:30</option><option value="01:45">01:45</option><option value="02:00">02:00</option><option value="02:15">02:15</option><option value="02:30">02:30</option><option value="02:45">02:45</option><option value="03:00">03:00</option><option value="03:15">03:15</option><option value="03:30">03:30</option><option value="03:45">03:45</option><option value="04:00">04:00</option><option value="04:15">04:15</option><option value="04:30">04:30</option><option value="04:45">04:45</option><option value="05:00">05:00</option><option value="05:15">05:15</option><option value="05:30">05:30</option><option value="05:45">05:45</option><option value="06:00">06:00</option><option value="06:15">06:15</option><option value="06:30">06:30</option><option value="06:45">06:45</option><option value="07:00">07:00</option><option value="07:15">07:15</option><option value="07:30">07:30</option><option value="07:45">07:45</option><option value="08:00">08:00</option><option value="08:15">08:15</option><option value="08:30">08:30</option><option value="08:45">08:45</option><option value="09:00">09:00</option><option value="09:15">09:15</option><option value="09:30">09:30</option><option value="09:45">09:45</option><option value="10:00">10:00</option><option value="10:15">10:15</option><option value="10:30">10:30</option><option value="10:45">10:45</option><option value="11:00">11:00</option><option value="11:15">11:15</option><option value="11:30">11:30</option><option value="11:45">11:45</option><option value="12:00">12:00</option><option value="12:15">12:15</option><option value="12:30">12:30</option><option value="12:45">12:45</option><option value="13:00">13:00</option><option value="13:15">13:15</option><option value="13:30">13:30</option><option value="13:45">13:45</option><option value="14:00">14:00</option><option value="14:15">14:15</option><option value="14:30">14:30</option><option value="14:45">14:45</option><option value="15:00">15:00</option><option value="15:15">15:15</option><option value="15:30">15:30</option><option value="15:45">15:45</option><option value="16:00">16:00</option><option value="16:15">16:15</option><option value="16:30">16:30</option><option value="16:45">16:45</option><option value="17:00">17:00</option><option value="17:15">17:15</option><option value="17:30">17:30</option><option value="17:45">17:45</option><option value="18:00">18:00</option><option value="18:15">18:15</option><option value="18:30">18:30</option><option value="18:45">18:45</option><option value="19:00">19:00</option><option value="19:15">19:15</option><option value="19:30">19:30</option><option value="19:45">19:45</option><option value="20:00">20:00</option><option value="20:15">20:15</option><option value="20:30">20:30</option><option value="20:45">20:45</option><option value="21:00">21:00</option><option value="21:15">21:15</option><option value="21:30">21:30</option><option value="21:45">21:45</option><option value="22:00">22:00</option><option value="22:15">22:15</option><option value="22:30">22:30</option><option value="22:45">22:45</option><option value="23:00">23:00</option><option value="23:15">23:15</option><option value="23:30">23:30</option><option value="23:45">23:45</option></select></div><div id="availabilityHint3" class="sub" style="grid-column:1/-1;margin-top:-2px;font-size:11px"></div>
    </div>
  </div>
  <div class="field"><label>備考</label><textarea id="note" maxlength="250" placeholder="必要な場合のみ入力"></textarea></div>
  <div class="card" style="margin:12px 0;border:1px solid #d7ad45;padding:12px">
    <div style="font-weight:900">研修ポリシー</div>
    <button id="openPolicyBtn" type="button" class="btn small" style="margin-top:8px" onclick="openTrainingPolicy()">内容を確認</button>
    <label style="display:flex;gap:8px;align-items:flex-start;margin-top:10px;font-weight:800;line-height:1.4">
      <input id="policyAgree" type="checkbox" disabled style="width:20px;height:20px;margin-top:1px">
      <span>研修ポリシーを確認し、同意します</span>
    </label>
    <div id="policyReadHint" class="sub" style="margin-top:8px">※内容確認後にチェックできます。</div>
  </div>
  <button id="bookingSubmitBtn" type="button" class="btn primary" style="width:100%">申請する</button>
</div></div>`;

const PUBLIC_SCRIPT = String.raw`
let selectedTraining=null,myProfile=null;
const statusLabels={pending:'承認待ち',reserved:'予約確定',completed:'受講済み',retake:'再受講',absent:'欠席',cancelled:'キャンセル',expired:'希望日時超過'};

function enableHistoryModalScroll(){
 const modal=document.getElementById('historyModal');
 const scroller=modal?.querySelector('.modalCard');
 if(!scroller)return;
 scroller.style.overflowY='auto';
 scroller.style.webkitOverflowScrolling='touch';
 scroller.style.touchAction='pan-y';
}




function updateJstCurrentTime(prefix){
 const parts=new Intl.DateTimeFormat('ja-JP',{
   timeZone:'Asia/Tokyo',
   year:'numeric',month:'2-digit',day:'2-digit',
   weekday:'short',
   hour:'2-digit',minute:'2-digit',second:'2-digit',
   hour12:false
 }).formatToParts(new Date());

 const get=t=>parts.find(x=>x.type===t)?.value||'';
 const timeEl=document.getElementById(prefix+'CurrentTime');
 const dateEl=document.getElementById(prefix+'CurrentDate');

 if(timeEl)timeEl.textContent=get('hour')+':'+get('minute')+':'+get('second');
 if(dateEl)dateEl.textContent=
   get('year')+'/'+get('month')+'/'+get('day')+'（'+get('weekday')+'）';
}

function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function noticeIn(id,t,c){document.getElementById(id).innerHTML='<div class="notice '+(c||'')+'">'+esc(t)+'</div>'}
function show(t,c){const e=document.getElementById('msg');e.innerHTML='<div class="notice '+c+'">'+esc(t)+'</div>';setTimeout(()=>e.innerHTML='',4200)}

function showAuth(){document.getElementById('authView').style.display='block';document.getElementById('loggedInView').style.display='none'}
function showLoggedIn(){document.getElementById('authView').style.display='none';document.getElementById('loggedInView').style.display='block'}

async function loadDiscordLoginConfig(){
 const b=document.getElementById('discordTraineeLoginBtn');
 const msg=document.getElementById('discordLoginMsg');
 try{
   const r=await fetch('/api/auth/discord/config',{cache:'no-store'});
   const d=await r.json().catch(()=>({}));
   if(d.enabled){
     if(b){b.style.display='block';b.style.pointerEvents='auto';b.style.opacity='1'}
     if(msg){msg.className='notice success';msg.textContent='Discordログインを利用できます。'}
   }else{
     if(b){b.style.pointerEvents='none';b.style.opacity='.55'}
     if(msg){msg.className='notice error';msg.textContent='Discord連携の設定が未完了です。管理者にお問い合わせください。'}
   }
 }catch(_){
   if(msg){msg.className='notice error';msg.textContent='Discord連携状態を確認できませんでした。再読み込みしてください。'}
 }
}
async function restoreTrainee(){
 const r=await fetch('/api/trainee/session');
 if(!r.ok){showAuth();return}
 const d=await r.json();myProfile=d.profile;showLoggedIn();await loadMyPage();
}
async function traineeLogout(){
 await fetch('/api/trainee/logout',{method:'POST'});
 myProfile=null;showAuth();
}
async function load(){
 const el=document.getElementById('list');
 try{
   // IMPORTANT:
   // "現在の研修" uses the same progress API as the ledger.
   // This prevents the ledger and current-training section from disagreeing.
   const [progressRes,profileRes]=await Promise.all([
     fetch('/api/trainee/progress',{cache:'no-store'}),
     fetch('/api/trainee/profile',{cache:'no-store'})
   ]);

   if(progressRes.status===401 || profileRes.status===401){showAuth();return}

   const progressData=await progressRes.json().catch(()=>({}));
   const profileData=await profileRes.json().catch(()=>({}));

   if(!progressRes.ok){
     el.innerHTML='<div class="notice error">'+esc(progressData.error||'研修進捗を取得できませんでした')+'</div>';
     return;
   }

   const programs=Array.isArray(progressData.programs)?progressData.programs:[];
   if(!programs.length){
     el.innerHTML='<div class="empty">研修プログラムが登録されていません。</div>';
     return;
   }

   // The first unfinished program in the ledger is always the current training.
   const currentIndex=programs.findIndex(p=>String(p.status||'')!=='completed');
   const current=currentIndex>=0?programs[currentIndex]:null;

   if(!current){
     el.innerHTML='<div class="empty">すべての研修を受講済みです。</div>';
     return;
   }

   const history=Array.isArray(profileData.history)?profileData.history:[];
   const previousProgram=currentIndex>0?programs[currentIndex-1]:null;
   const unlockReservationId=Number(previousProgram?.completion_reservation_id||0);

   // IMPORTANT:
   // Ignore stale/premature reservations made before this training became available.
   // A reservation is valid for the "current training" state only if it was created
   // after the previous program was completed.
   const currentHistory=history.filter(x=>
     Number(x.training_id)===Number(current.training_id) &&
     Number(x.id||0)>unlockReservationId
   );
   const latest=currentHistory[0]||null;
   const state=String(latest?.status||'');

   if(traineeSurveyGate.blocked){
     el.innerHTML=
       '<div class="card">'+
         '<div class="title">'+esc(current.title||'研修')+'</div>'+
         '<div class="notice error" style="margin-top:8px"><b>前回研修のアンケート回答が必要です。</b><br>アンケート回答後に、この研修を申請できます。</div>'+
         '<button class="btn primary" style="width:100%;margin-top:8px" type="button" onclick="openSurveyModal()">アンケート回答へ</button>'+
       '</div>';
     return;
   }

   // If currentHistory is empty, this is a genuine first application even if
   // old expired/retake rows exist for the same training_id from before unlock.
   const orientation=String(current.title||'').trim()==='オリエンテーション';
   const waiting=state==='pending';
   const reserved=state==='reserved';
   const currentTitle=String(current.title||'');
   const violationOnline=currentTitle.includes('違反')&&currentTitle.includes('テスト');
   const recruitmentOnline=!violationOnline&&currentTitle.includes('本採用')&&currentTitle.includes('試験');
   const academicOnline=!violationOnline&&!recruitmentOnline&&((currentTitle.includes('学科')&&(currentTitle.includes('テスト')||currentTitle.includes('試験')))||currentTitle.includes('中間試験'));
   const onlineKind=violationOnline?'violation':academicOnline?'academic':'recruitment';
   const onlineLabel=violationOnline?'違反テスト':academicOnline?'学科テスト':'本採用筆記試験';
   const onlineEnabled=violationOnline?profileData.violation_exam_enabled:academicOnline?profileData.academic_exam_enabled:profileData.written_exam_enabled;
   const disabled=orientation||waiting||reserved;
   const message=orientation
     ?'オリエンテーションは管理者が受講済みを登録します。'
     :waiting
       ?'現在、承認待ちです。'
       :reserved
         ?'承認済みです。受講完了後に次の研修が表示されます。'
         :state==='retake'
           ?'再受講が必要です。もう一度申請してください。'
           :state==='expired'
             ?'希望日時を過ぎました。あらためて希望日時を選んで再申請してください。'
             :'次に受講する研修です。希望日時を選んで申請してください。';

   const buttonText=orientation
     ?'管理者確認待ち'
     :waiting
       ?'承認待ち'
       :reserved
         ?'受講待ち'
         :state==='retake'
           ?'再申請する'
           :state==='expired'
             ?'希望日時を再申請'
             :'申請する';

   el.innerHTML=
     '<div class="card profileCard">'+
       '<div class="title">'+esc(current.title||'研修')+'</div>'+
       (reserved?'<div class="portalReservation"><b>予約確定</b><div>'+esc([latest.confirmed_date,latest.confirmed_time].filter(Boolean).join(' '))+'</div><div>担当教官：'+esc(latest.assigned_instructor||'未設定')+'</div></div>':'')+
       (reserved&&(violationOnline||recruitmentOnline||academicOnline)&&(onlineEnabled||latest.written_status)?'<a class="btn primary" style="display:block;text-align:center;margin:10px 0;width:100%" href="/trainee/written-exam?reservation='+Number(latest.id)+'&kind='+onlineKind+'">'+onlineLabel+'を開く</a>':'')+
       '<div class="between" style="margin-top:10px">'+
         '<span class="sub">'+message+'</span>'+
         '<button class="btn primary bookingBtn" data-id="'+Number(current.training_id||0)+'" data-title="'+encodeURIComponent(current.title||'研修')+'" '+(disabled?'disabled':'')+'>'+buttonText+'</button>'+
       '</div>'+
     '</div>';

   document.querySelectorAll('.bookingBtn:not([disabled])').forEach(btn=>
     btn.addEventListener('click',()=>openBooking(Number(btn.dataset.id),decodeURIComponent(btn.dataset.title)))
   );
 }catch(_){
   el.innerHTML='<div class="notice error">現在の研修を取得できませんでした。再読み込みしてください。</div>';
 }
}

function setPreferredTimeLoading(selectId,text='日付を先に選択'){
 const el=document.getElementById(selectId);
 if(!el)return;
 el.innerHTML='<option value="">'+text+'</option>';
 el.value='';
 el.disabled=true;
}
async function loadPreferredAvailability(dateId,timeId){
 const dateEl=document.getElementById(dateId);
 const timeEl=document.getElementById(timeId);
 if(!dateEl||!timeEl)return;

 const hintMap={
   preferredTime:'availabilityHint1',
   preferredTime2:'availabilityHint2',
   preferredTime3:'availabilityHint3'
 };
 const hint=document.getElementById(hintMap[timeId]||'');

 const date=String(dateEl.value||'').trim();
 if(!date){
   setPreferredTimeLoading(timeId,'日付を先に選択');
   if(hint)hint.textContent='';
   return;
 }

 timeEl.disabled=true;
 timeEl.innerHTML='<option value="">空き時間を確認中...</option>';
 if(hint)hint.textContent='登録済み空き時間を確認しています...';

 try{
   const r=await fetch('/api/availability-options?date='+encodeURIComponent(date),{cache:'no-store'});
   const d=await r.json().catch(()=>({}));
   if(!r.ok)throw new Error(d.error||'空き時間を取得できませんでした');

   const options=Array.isArray(d.options)?d.options:[];
   const registeredOptions=new Set(Array.isArray(d.registered_options)?d.registered_options:[]);
   const ranges=Array.isArray(d.ranges)?d.ranges:[];

   if(hint){
     if(ranges.length){
       const unique=[];
       const seen=new Set();
       for(const x of ranges){
         const label=String(x.start||'')+'〜'+String(x.end||'');
         if(label==='〜'||seen.has(label))continue;
         seen.add(label);
         unique.push(label);
       }
       hint.innerHTML='<b>この日の登録済み空き時間：</b> '+unique.map(x=>esc(x)).join(' / ');
     }else{
       hint.textContent='この日は登録済みの空き時間がありません。';
     }
   }

   if(!options.length){
     timeEl.innerHTML='<option value="">予約可能な時間なし</option>';
     timeEl.disabled=true;
     return;
   }

   timeEl.innerHTML='<option value="">時間を選択</option>'+
     options.map(t=>{
       const registered=registeredOptions.has(t);
       return '<option value="'+esc(t)+'">'+esc(t)+(registered?'  ◎ 登録済み':'  ※ 登録外')+'</option>';
     }).join('');
   timeEl.dataset.registeredOptions=JSON.stringify([...registeredOptions]);
   timeEl.disabled=false;
   updatePreferredAvailabilityWarning(timeId);
 }catch(e){
   timeEl.innerHTML='<option value="">取得エラー</option>';
   timeEl.disabled=true;
   if(hint)hint.textContent='空き時間を取得できませんでした。';
 }
}
function updatePreferredAvailabilityWarning(timeId){
 const timeEl=document.getElementById(timeId);
 if(!timeEl)return;
 const hintMap={
   preferredTime:'availabilityHint1',
   preferredTime2:'availabilityHint2',
   preferredTime3:'availabilityHint3'
 };
 const hint=document.getElementById(hintMap[timeId]||'');
 if(!hint)return;

 const value=String(timeEl.value||'').trim();
 if(!value)return;

 let registered=[];
 try{registered=JSON.parse(timeEl.dataset.registeredOptions||'[]')}catch(_){}
 if(registered.includes(value)){
   hint.innerHTML='<span style="color:#16794b;font-weight:900">◎ この時間は教官の事前登録済みです。</span>';
 }else{
   hint.innerHTML='<span style="color:#b54708;font-weight:900">⚠️ この時間は教官の事前登録外です。申請はできますが、確実に受講できるわけではありません。</span>';
 }
}
function setupPreferredAvailabilitySelectors(){
 const pairs=[
   ['preferredDate','preferredTime'],
   ['preferredDate2','preferredTime2'],
   ['preferredDate3','preferredTime3']
 ];
 pairs.forEach(([dateId,timeId])=>{
   const dateEl=document.getElementById(dateId);
   const timeEl=document.getElementById(timeId);
   if(!dateEl||!timeEl)return;
   if(dateEl.dataset.availabilityBound!=='1'){
     dateEl.dataset.availabilityBound='1';
     dateEl.addEventListener('change',()=>loadPreferredAvailability(dateId,timeId));
   }
   if(timeEl.dataset.availabilityWarnBound!=='1'){
     timeEl.dataset.availabilityWarnBound='1';
     timeEl.addEventListener('change',()=>updatePreferredAvailabilityWarning(timeId));
   }
   setPreferredTimeLoading(timeId);
 });
}

function openBooking(id,title){
 setTimeout(fitBookingModalToViewport,0);
 selectedTraining={id,title};
 document.getElementById('bookingMsg').innerHTML='';
 if(document.getElementById('policyAgree')){
  document.getElementById('policyAgree').checked=false;
  document.getElementById('policyAgree').disabled=true;
 }
 const policyHint=document.getElementById('policyReadHint');
 if(policyHint)policyHint.textContent='※内容確認後にチェックできます。';
 document.getElementById('bookTitle').textContent=title+' 申請';
 const now=new Date();
 const local=new Date(now.getTime()-now.getTimezoneOffset()*60000).toISOString().slice(0,10);
 ['preferredDate','preferredDate2','preferredDate3'].forEach(id=>{const el=document.getElementById(id);if(el){el.min=local;el.value='';}});
 setupPreferredAvailabilitySelectors();
 document.getElementById('booking').classList.add('open')
}
function closeBooking(){document.getElementById('booking').classList.remove('open')}
function instructorStamp(name){
 const n=String(name||'担当教官').trim()||'担当教官';
 const cls=n.length>=9?'stName long':'stName';
 return '<div class="instructorStamp" title="担当教官：'+esc(n)+'"><div class="stStar">★</div><div class="stTop">LOMITA POLICE</div><div class="'+cls+'">'+esc(n)+'</div><div class="stDone">CERTIFIED</div></div>';
}
function openCompletionCertificate(name,date,total){
 const modal=document.getElementById('completionCertificateModal');
 const body=document.getElementById('completionCertificateBody');
 if(!modal||!body)return;
 body.innerHTML=
   '<div class="certificatePaper">'+
     '<div class="certificateKicker">LOMITA POLICE TRAINING DIVISION</div>'+
     '<div class="certificateTitle">研修修了証</div>'+
     '<div class="certificateSub">CERTIFICATE OF COMPLETION</div>'+
     '<div class="certificateName">'+esc(name||'研修生')+'</div>'+
     '<div class="certificateBody">上記の者は、LOMITA POLICEが定める<br>全研修課程を修了したことを証します。</div>'+
     '<div class="certificateSeal">修了</div>'+
     '<div class="certificateDate">修了日：'+esc(String(date||'').replaceAll('-','/'))+'</div>'+
     '<div class="certificateBody" style="margin-top:8px">修了研修：'+Number(total||0)+' / '+Number(total||0)+'</div>'+
     '<div class="completionDivision">LOMITA POLICE TRAINING DIVISION</div>'+
   '</div>';
 modal.classList.add('open');
}
function closeCompletionCertificate(){
 document.getElementById('completionCertificateModal')?.classList.remove('open');
}

function ledgerStamp(name){
 const n=String(name||'担当教官').trim()||'担当教官';
 if(n==='既修了認定'){
   return '<div class="ledgerStampMini" title="途中参加による既修了認定">'+
     '<div class="s1">既修了</div>'+
     '<div class="s2">認定</div>'+
     '<div class="s3">承認</div>'+
   '</div>';
 }
 const cls=n.length>=9?'s2 long':'s2';
 return '<div class="ledgerStampMini" title="担当教官：'+esc(n)+'">'+
   '<div class="s1">修了印</div>'+
   '<div class="'+cls+'">'+esc(n)+'</div>'+
   '<div class="s3">承認</div>'+
 '</div>';
}



function renderTrainingLimitNotice(cycle){
 const box=document.getElementById('trainingLimitNotice');
 const text=document.getElementById('trainingLimitText');
 if(!box||!text)return;

 const c=cycle||{};
 box.classList.remove('urgent');

 if(!c.started){
   text.innerHTML=
     'オリエンテーション実施日から <b>30日以内</b> に全研修を修了してください。'+
     '期限を過ぎると、それまでの研修進捗は自動的にリセットされます。';
   return;
 }

 const rawStart=String(c.start_date||'');
 const rawDeadline=String(c.deadline_date||'');
 const start=rawStart.replaceAll('-','/');
 const deadline=rawDeadline.replaceAll('-','/');
 const left=Number(c.days_remaining);

 if(rawStart && rawStart>new Intl.DateTimeFormat('sv-SE',{timeZone:'Asia/Tokyo',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date())){
   text.innerHTML='研修期限情報を再計算しています。画面を更新してください。';
   return;
 }
 if(Number.isFinite(left) && left<=7)box.classList.add('urgent');

 text.innerHTML=
   '研修開始：<b>'+esc(start)+'</b>　期限：<b>'+esc(deadline)+'</b><br>'+
   (Number.isFinite(left)
     ?'残り <b>'+Math.max(0,left)+'日</b>。'
     :'')+
   '表示された期限までに全研修を修了してください。期限超過で進捗がリセットされます。';
}


async function loadProgress(){
 const el=document.getElementById('trainingProgressList');
 if(!el)return;
 try{
   const r=await fetch('/api/trainee/progress',{cache:'no-store'});
   const d=await r.json().catch(()=>({}));
   if(r.status===401)return;
   if(!r.ok){
     el.innerHTML='<div class="notice error">'+esc(d.error||'進捗を取得できませんでした')+'</div>';
     return;
   }
   const limitNotice=document.getElementById('trainingLimitNotice');
   if(el.contains(limitNotice))el.after(limitNotice);
   renderTrainingLimitNotice(d.cycle||{});
   document.getElementById('trainingLimitNotice').hidden=!!d.all_completed;
   const rows=Array.isArray(d.programs)?d.programs:[];
   if(!rows.length){
     el.innerHTML='<div class="empty">研修プログラムが登録されていません。</div>';
     return;
   }
   const completed=rows.filter(p=>p.status==='completed').length;
   const completionDate=String(d.all_completed_at||'');
   const completionName=String(myProfile?.player_name||'研修生');
   const completionCard=d.all_completed
     ?'<div class="completionHero">'+
        '<div class="completionStars">★ ★ ★</div>'+
        '<div class="completionHeroTitle">全研修修了</div>'+
        '<div class="completionHeroLine"></div>'+
        '<div class="completionHeroGrid">'+
          '<div class="completionHeroMeta">'+
            '<div class="completionHeroMetaRow"><span>研修生名</span><b>'+esc(completionName)+'</b></div>'+
            '<div class="completionHeroMetaRow"><span>修了日</span><b>'+esc(completionDate.replaceAll('-','/'))+'</b></div>'+
            '<div class="completionHeroMetaRow"><span>修了研修</span><b>'+completed+' / '+rows.length+'</b></div>'+
          '</div>'+
          '<div class="completionBigSeal">修了</div>'+
        '</div>'+
        '<div class="completionDivision">LOMITA POLICE TRAINING DIVISION</div>'+
       '</div>'+
       '<button type="button" class="completionCertBtn" id="completionCertBtn">▣　修了証を表示　›</button>'
     :'';
   const perRow=8;
   const groups=[];
   for(let i=0;i<rows.length;i+=perRow)groups.push(rows.slice(i,i+perRow));

   const makeCells=(group,offset)=>{
     const filled=[...group];
     while(filled.length<perRow)filled.push(null);

     const stampRow=
       '<div class="ledgerCell label">月日<br>修了印</div>'+
       filled.map((p,j)=>{
         if(!p)return '<div class="ledgerCell empty">—</div>';
         const done=p.status==='completed';
         return '<div class="ledgerCell item '+(done?'done':'pending')+'">'+
           '<div class="itemNo">'+(offset+j+1)+'</div>'+
           '<div class="completionSealWrap">'+
             (done?ledgerStamp(p.assigned_instructor):'<div class="ledgerPendingSeal">未</div>')+
             (done?'<div class="completionDate">'+esc(String(p.completed_date||'').replaceAll('-','/'))+'</div>':'')+
             (done?'<div class="completionTeacher">'+esc(p.assigned_instructor||'')+'</div>':'')+
           '</div>'+
         '</div>';
       }).join('');

     const itemRow=
       '<div class="ledgerCell label">研修項目名</div>'+
       filled.map((p,j)=>{
         if(!p)return '<div class="ledgerCell empty">—</div>';
         return '<div class="ledgerCell item">'+
           '<div class="itemTitle">'+esc(p.title||('研修 '+(offset+j+1)))+'</div>'+
         '</div>';
       }).join('');

     return stampRow+itemRow;
   };

   const pct=Math.round(completed*100/rows.length);
   el.innerHTML=
    '<div class="portalProgress"><div class="between"><b>研修進捗</b><strong>'+pct+'%</strong></div><progress max="100" value="'+pct+'" aria-label="研修進捗"></progress><div class="between"><span>'+completed+' / '+rows.length+' 研修修了</span><span>残り '+(rows.length-completed)+' 研修</span></div></div>'+
    completionCard+
    '<details class="portalLedger"><summary>研修進捗表・修了印を見る</summary><div class="ledgerScroll">'+
      '<div class="ledgerPaper">'+
        '<div class="ledgerTop">'+
          '<div><b>研修進捗表</b></div>'+
          '<div>修了 '+completed+' / '+rows.length+'</div>'+
        '</div>'+
        groups.map((g,idx)=>'<div class="ledgerTable">'+makeCells(g,idx*perRow)+'</div>').join('')+
        '<div class="ledgerLegend">横にスワイプして原簿全体を確認できます。</div>'+
      '</div>'+
    '</div></details>'+
    (d.all_completed?'<div class="card finishedTrainingCard"><div class="finishedTrainingCheck">✓</div><div><div style="font-weight:1000;color:#0c2748">すべての研修が完了しています</div><div class="sub">お疲れさまでした。引き続き、日々の業務に励んでください。</div></div></div>':'');
   const progressCard=el.querySelector('.portalProgress');
   if(progressCard && limitNotice)progressCard.appendChild(limitNotice);
   if(d.all_completed){
     document.getElementById('completionCertBtn')?.addEventListener('click',()=>openCompletionCertificate(completionName,completionDate,rows.length));
   }
 }catch(_){
   el.innerHTML='<div class="notice error">進捗を取得できませんでした。</div>';
 }
}

async function updateMyPlayerName(name){
 const r=await fetch('/api/trainee/profile',{
   method:'PUT',
   headers:{'content-type':'application/json'},
   body:JSON.stringify({player_name:name})
 });
 const d=await r.json().catch(()=>({}));
 if(!r.ok)throw new Error(d.error||'プレイヤー名を変更できませんでした');
 return d;
}

function openRequiredPlayerName(){
 document.getElementById('playerNameRequiredModal')?.classList.add('open');
 setTimeout(()=>document.getElementById('playerNameRequiredInput')?.focus(),80);
}
function closeRequiredPlayerName(){
 document.getElementById('playerNameRequiredModal')?.classList.remove('open');
}

async function saveRequiredPlayerName(){
 const input=document.getElementById('playerNameRequiredInput');
 const msg=document.getElementById('playerNameRequiredMsg');
 const name=String(input?.value||'').trim();
 if(!name){if(msg)msg.textContent='プレイヤー名を入力してください。';return}
 try{
   await updateMyPlayerName(name);
   closeRequiredPlayerName();
   await loadMyPage();
 }catch(err){
   if(msg)msg.textContent=err.message||'プレイヤー名を登録できませんでした。';
 }
}

async function editPlayerName(){
 const current=String(myProfile?.player_name||'');
 const next=prompt('新しいプレイヤー名を入力してください。',current);
 if(next===null)return;
 const name=String(next).trim();
 if(!name){alert('プレイヤー名を入力してください。');return}
 try{
   const d=await updateMyPlayerName(name);
   myProfile=d.profile||myProfile;
   show('プレイヤー名を変更しました。','success');
   await loadMyPage();
 }catch(err){
   alert(err.message||'プレイヤー名を変更できませんでした');
 }
}


const surveyState={};
function surveyStars(id,key,label){
 return '<div class="surveyField"><label>'+esc(label)+'</label><div class="surveyStars">'+
 [1,2,3,4,5].map(v=>'<button type="button" onclick="setSurveyRating('+id+',\''+key+'\','+v+',this)">'+v+'</button>').join('')+
 '</div></div>';
}
function setSurveyRating(id,key,v,btn){
 surveyState[id]=surveyState[id]||{}; surveyState[id][key]=v;
 btn.parentElement.querySelectorAll('button').forEach((b,i)=>b.classList.toggle('active',i<v));
}
let extraSurveyQuestions=[];
async function loadPendingSurveys(){
 const el=document.getElementById('surveyList');
 const badge=document.getElementById('surveyPendingBadge');
 const btn=document.getElementById('openSurveyBtn');
 if(!el)return;
 const r=await fetch('/api/trainee/surveys/pending',{cache:'no-store'});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){
   if(badge)badge.textContent='!';
   if(btn)btn.classList.add('primary');
   el.innerHTML='<div class="notice error">'+esc(d.error||'アンケートを読み込めませんでした。')+'</div>';
   return;
 }
 extraSurveyQuestions=Array.isArray(d.questions)?d.questions:[];
 const rows=Array.isArray(d.rows)?d.rows:[];
 if(badge)badge.textContent=String(rows.length);
 if(btn)btn.classList.toggle('primary',rows.length>0);
 el.innerHTML=rows.length?rows.map(x=>{
   const id=Number(x.reservation_id);
   return '<div class="surveyCard"><div class="title">'+esc(x.training_title||'研修')+'</div>'+
    '<div class="sub">担当教官：'+esc(x.assigned_instructor||'未設定')+'</div>'+
    surveyStars(id,'instructor_rating','教官の説明は分かりやすかったですか？')+
    surveyStars(id,'content_rating','研修内容を十分に理解できましたか？')+
    extraSurveyQuestions.map(q=>surveyStars(id,'extra_'+Number(q.id),esc(q.label))).join('')+
    surveyStars(id,'difficulty_rating','研修の進行速度は適切でしたか？')+
    surveyStars(id,'satisfaction_rating','今回の研修に満足していますか？')+
    '<div class="surveyField"><label>改善してほしい点やご意見（必須）</label><textarea id="surveyComment_'+id+'" placeholder="良かった点・改善点などを入力してください"></textarea></div>'+
    '<button class="btn primary" style="width:100%;margin-top:10px" type="button" onclick="submitTrainingSurvey('+id+')">アンケートを送信</button></div>';
 }).join(''):'<div class="empty">現在、未回答のアンケートはありません。</div>';
}

function openSurveyModal(){
 const m=document.getElementById('surveyModal');
 if(!m)return;
 loadPendingSurveys();
 m.style.display='flex';
 document.body.style.overflow='hidden';
}
function closeSurveyModal(){
 const m=document.getElementById('surveyModal');
 if(m)m.style.display='none';
 document.body.style.overflow='';
}
async function submitTrainingSurvey(id){
 const s=surveyState[id]||{};
 if(['instructor_rating','content_rating','difficulty_rating','satisfaction_rating',...extraSurveyQuestions.map(q=>'extra_'+q.id)].some(k=>!s[k])){
   alert('すべての評価項目に1〜5で回答してください。');return;
 }
 const comment=String(document.getElementById('surveyComment_'+id)?.value||'').trim();
 if(!comment){
   alert('自由コメントも必須です。');
   document.getElementById('surveyComment_'+id)?.focus();
   return;
 }
 if(!confirm('この内容でアンケートを送信しますか？'))return;
 const r=await fetch('/api/trainee/surveys',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({reservation_id:id,...s,comment,extra:Object.fromEntries(extraSurveyQuestions.map(q=>[q.id,s["extra_"+q.id]]))})});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){
   alert((d.error||'アンケートを送信できませんでした')+(d.detail?'\n'+d.detail:''));
   return;
 }
 alert('アンケートを送信しました。ありがとうございます。');
 delete surveyState[id]; await loadPendingSurveys();
 await loadSurveyGate();
 if(typeof loadMyPage==='function')await loadMyPage();
}



let traineeSurveyGate={blocked:false,reservation_id:0,training_title:''};

async function loadSurveyGate(){
 try{
   const r=await fetch('/api/trainee/survey-gate',{cache:'no-store'});
   const d=await r.json().catch(()=>({}));
   traineeSurveyGate={
     blocked:!!d.blocked,
     reservation_id:Number(d.reservation_id||0),
     training_title:String(d.training_title||'')
   };
 }catch(_){
   traineeSurveyGate={blocked:false,reservation_id:0,training_title:''};
 }
}

async function loadMyPage(){
 await loadSurveyGate();
 const r=await fetch('/api/trainee/profile');
 const d=await r.json().catch(()=>({}));
 if(r.status===401){showAuth();return}
 if(!r.ok)return;
 myProfile=d.profile;
 const summaryEl=document.getElementById('mySummary');
 summaryEl.classList.add('compactSummary');
 if(!String(d.profile.player_name||'').trim())openRequiredPlayerName();
 document.getElementById('portalPlayerName191').textContent=d.profile.player_name||'プレイヤー名未登録';
 summaryEl.innerHTML=
  '<div class="dashboardProgressBox">'+
    '<div class="dashboardProgressHead"><div class="dashboardProgressTitle">研修進捗表</div></div>'+
    '<div id="trainingProgressList" class="trainingProgressGrid"><div class="empty">進捗を読み込み中...</div></div>'+
  '</div>';
 loadProgress();
 loadPendingSurveys();
 const h=document.getElementById('myHistory');
 h.innerHTML=d.history.length?d.history.map(x=>'<div class="card">'+(x.status==='completed'?'<div class="completedHistory"><div class="completedHistoryMain">':'')+'<div class="between"><div><span class="pill '+esc(x.status)+'">'+esc(statusLabels[x.status]||x.status)+'</span><div class="title" style="margin-top:7px">'+esc(x.title)+'</div></div>'+(x.status==='pending'||x.status==='reserved'?'<button class="btn danger small traineeCancelBtn" data-id="'+x.id+'">申請キャンセル</button>':'')+'</div>'+(x.written_status&&['reserved','completed','retake'].includes(x.status)?'<a class="btn small" style="display:block;text-align:center;margin-top:8px" href="/trainee/written-exam?reservation='+Number(x.id)+'&kind='+(String(x.title||'').includes('違反')&&String(x.title||'').includes('テスト')?'violation':String(x.title||'').includes('本採用')&&String(x.title||'').includes('試験')?'recruitment':'academic')+'">試験・結果</a>':'')+(x.preferred_date||x.preferred_time?'<div class="sub" style="margin-top:7px">第1希望：'+esc([x.preferred_date||'',x.preferred_time||''].filter(Boolean).join(' '))+'</div>':'')+
(x.preferred_date2||x.preferred_time2?'<div class="sub"><b>第2希望：</b>'+esc([x.preferred_date2||'',x.preferred_time2||''].filter(Boolean).join(' '))+'</div>':'')+
(x.preferred_date3||x.preferred_time3?'<div class="sub"><b>第3希望：</b>'+esc([x.preferred_date3||'',x.preferred_time3||''].filter(Boolean).join(' '))+'</div>':'')+(x.confirmed_date||x.confirmed_time?'<div style="margin-top:7px;font-weight:900">✅ 確定日時：'+esc([x.confirmed_date||'',x.confirmed_time||''].filter(Boolean).join(' '))+'</div>':'')+(x.assigned_instructor?'<div class="sub" style="margin-top:7px">担当教官：'+esc(x.assigned_instructor)+'</div>':'')+(x.note?'<div class="sub">備考：'+esc(x.note)+'</div>':'')+(x.status==='completed'?'</div></div>':'')+'</div>').join(''):'<div class="empty">まだ申請・受講履歴はありません。</div>';
 document.querySelectorAll('.traineeCancelBtn').forEach(b=>b.addEventListener('click',()=>cancelMyReservation(Number(b.dataset.id))));
 await load();
}
async function cancelMyReservation(id){
 if(!confirm('この研修申請をキャンセルしますか？'))return;
 const r=await fetch('/api/trainee/reservations/'+id+'/cancel',{method:'POST'});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'キャンセルできませんでした');return}
 show('申請をキャンセルしました。','success');
 await loadMyPage();
}
async function openTrainingPolicy(){
 const m=document.getElementById('policyModal'),e=document.getElementById('policyBody');
 if(!m||!e)return;
 m.classList.add('open');e.textContent='読み込み中...';
 try{
  const r=await fetch('/api/training-policy',{cache:'no-store'});
  const d=await r.json().catch(()=>({}));
  e.textContent=String(d.body||'研修ポリシーを取得できませんでした。');
  if(r.ok && d.body){
   const cb=document.getElementById('policyAgree');
   if(cb)cb.disabled=false;
   const hint=document.getElementById('policyReadHint');
   if(hint)hint.textContent='✓ 内容確認済みです。同意する場合はチェックしてください。';
  }
 }catch(_){e.textContent='研修ポリシーを取得できませんでした。'}
}
function closeTrainingPolicy(){document.getElementById('policyModal')?.classList.remove('open')}

async function submitBooking(){
 if(!selectedTraining)return;
 const policyCheckbox=document.getElementById('policyAgree');
 if(!policyCheckbox || policyCheckbox.disabled || !policyCheckbox.checked){
  noticeIn('bookingMsg','研修ポリシーの「内容を確認」を開き、内容を確認してから同意してください。','error');return;
 }
 const ids=['preferredDate','preferredTime','preferredDate2','preferredTime2','preferredDate3','preferredTime3'];
 const v=Object.fromEntries(ids.map(id=>[id,document.getElementById(id).value]));
 if(!v.preferredDate||!v.preferredTime){noticeIn('bookingMsg','第1希望の日時は必ず入力してください。','error');return}
 if((v.preferredDate2&&!v.preferredTime2)||(!v.preferredDate2&&v.preferredTime2)){noticeIn('bookingMsg','第2希望は日付と時間を両方入力してください。','error');return}
 if((v.preferredDate3&&!v.preferredTime3)||(!v.preferredDate3&&v.preferredTime3)){noticeIn('bookingMsg','第3希望は日付と時間を両方入力してください。','error');return}
 const btn=document.getElementById('bookingSubmitBtn');btn.disabled=true;btn.textContent='申請中...';
 try{
  const r=await fetch('/api/reservations',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({
   policy_agreed:true,training_id:selectedTraining.id,preferred_date:v.preferredDate,preferred_time:v.preferredTime,
   preferred_date2:v.preferredDate2,preferred_time2:v.preferredTime2,
   preferred_date3:v.preferredDate3,preferred_time3:v.preferredTime3,note:document.getElementById('note').value.trim()
  })});
  const d=await r.json().catch(()=>({}));
  if(r.status===401){closeBooking();showAuth();return}
  if(!r.ok){
   noticeIn('bookingMsg',d.error||'申請できませんでした','error');
   if(d.code==='availability_changed'){
    await Promise.all([
     loadPreferredAvailability('preferredDate','preferredTime'),
     loadPreferredAvailability('preferredDate2','preferredTime2'),
     loadPreferredAvailability('preferredDate3','preferredTime3')
    ]);
   }
   return
  }
  closeBooking();[...ids,'note'].forEach(id=>document.getElementById(id).value='');
  if(d.assignment_mode==='auto_single' && d.assigned_instructor){
    show('申請と同時に担当教官が確定しました：'+d.assigned_instructor,'success');
  }else if(d.assignment_mode==='discord_accept'){
    show('申請しました。対応可能な教官へ受理依頼を送信しました。','success');
  }else if(d.assignment_mode==='outside_availability'){
    show('申請しました。この時間は教官の事前登録外のため、受講できることは確約されていません。','success');
  }else{
    show('希望日時を付けて申請しました。承認をお待ちください。','success');
  }
  await loadMyPage();
 }finally{btn.disabled=false;btn.textContent='申請する'}
}
document.getElementById('bookingSubmitBtn')?.addEventListener('click',submitBooking);
document.getElementById('openPolicyBtn')?.addEventListener('click',openTrainingPolicy);
document.getElementById('closePolicyBtn')?.addEventListener('click',closeTrainingPolicy);
document.getElementById('policyModal')?.addEventListener('click',e=>{if(e.target.id==='policyModal')closeTrainingPolicy()});

document.getElementById('openHistoryBtn')?.addEventListener('click',()=>{
 const modal=document.getElementById('historyModal');
 modal?.classList.add('open');
 enableHistoryModalScroll();
 const scroller=modal?.querySelector('.modalCard');
 if(scroller)scroller.scrollTop=0;
});
document.getElementById('closeHistoryBtn')?.addEventListener('click',()=>document.getElementById('historyModal')?.classList.remove('open'));
document.getElementById('historyModal')?.addEventListener('click',e=>{if(e.target.id==='historyModal')e.currentTarget.classList.remove('open')});

loadDiscordLoginConfig();restoreTrainee();


updateJstCurrentTime('trainee');setInterval(()=>updateJstCurrentTime('trainee'),1000);

async function handleSurveyRequiredReservationError(d){
 if(d?.code==='survey_required'){
   alert(d.error||'前回研修のアンケート回答が必要です');
   await loadPendingSurveys();
   openSurveyModal();
   return true;
 }
 return false;
}


function fitBookingModalToViewport(){
 const sheet=document.querySelector('#booking .sheet');
 if(!sheet)return;
 const h=window.visualViewport?.height||window.innerHeight;
 sheet.style.maxHeight=Math.max(320,Math.floor(h*0.92))+'px';
}
window.visualViewport?.addEventListener('resize',fitBookingModalToViewport);
window.addEventListener('orientationchange',()=>setTimeout(fitBookingModalToViewport,120));

`;

const ADMIN_BODY = `
<style>
#loginView.wrap.login{max-width:480px;margin:0 auto;padding:clamp(20px,5vw,36px) 16px;box-sizing:border-box}
#loginView .gov-head{background:#fff;color:#173d67;border:1px solid #c5ced9;border-top:5px solid #173d67;border-radius:6px;padding:22px 20px;margin:0 0 16px;box-shadow:none;text-align:left}
#loginView .gov-kicker{font-size:11px;letter-spacing:.14em;font-weight:700;color:#52677e}
#loginView .gov-title{font-size:26px;line-height:1.4;font-weight:800;margin:8px 0 4px;color:#142c46}
#loginView .gov-sub{font-size:13px;color:#52677e}
#loginView .gov-card{background:#fff;border:1px solid #c5ced9;border-radius:6px;padding:20px;box-shadow:none}
#loginView .gov-card .title{color:#142c46}
#loginView .gov-action{display:flex;align-items:center;justify-content:center;width:100%;box-sizing:border-box;min-height:48px;border-radius:5px;margin:10px 0;text-align:center;text-decoration:none;font-size:15px;font-weight:700}
#loginView .gov-primary{background:#173d67;color:#fff;border:1px solid #173d67}
#loginView .gov-secondary{background:#fff;color:#173d67;border:1px solid #aab9ca}
#loginView .gov-action:focus-visible,#loginView summary:focus-visible{outline:3px solid #407bb7;outline-offset:3px}
#loginView .notice{margin:14px 0;color:#294d70;background:#edf3f9;border:1px solid #c5d5e5;border-radius:4px;font-size:13px}
#loginView details{border-top:1px solid #dce3eb;padding:12px 0;margin:0!important}
#loginView summary{font-size:13px;color:#354e68;cursor:pointer;overflow-wrap:anywhere}
#loginView .gov-footer{font-size:11px;color:#52677e;text-align:center;margin-top:16px;letter-spacing:.06em}
</style>
<div id="loginView" class="wrap login">
 <div class="gov-head">
   <div class="gov-kicker">LOMITA POLICE / ADMINISTRATION</div>
   <div class="gov-title">研修管理本部</div>
   <div class="gov-sub">管理者専用認証システム</div>
 </div>
 <div class="card gov-card">
   <div class="title" style="font-size:22px">管理者ログイン</div>
   <div class="sub" style="margin:6px 0 14px">登録済みの認証方法でログインしてください。</div>
   <a href="/admin/discord/login" class="btn gov-action gov-primary">Discordでログイン</a>
   <a href="/passkey/admin" class="btn gov-action gov-secondary">パスキーでログイン</a>
   <div class="notice" id="discordLoginStatus">初回ログイン後は、システム管理者による承認が必要です。</div>
   <details style="margin-top:16px"><summary>既存の管理者IDでログイン（移行用）</summary>
   <div id="loginMsg"></div><div class="field"><label>ログインID</label><input id="adminUsername"></div>
   <div class="field"><label>パスワード</label><input id="password" type="password"></div>
   <button id="adminLoginBtn" type="button" class="btn dark">管理画面を開く</button></details>
   <details style="margin-top:14px"><summary>初回のシステム管理者設定（移行用）</summary><div id="adminSetupArea"></div><button class="btn small" type="button" onclick="showInitialAdminSetup()">初回設定を開く</button></details>
   <a href="/" class="btn gov-action gov-secondary">トップへ戻る</a>
 </div>
 <div class="gov-footer">LOMITA POLICE · 管理者専用</div>
</div>
<div id="adminView" style="display:none"><div class="wrap">
 <div class="header"><div class="between"><div><span class="badge">LOMITA POLICE</span><div class="brand">研修管理本部</div><div class="sub">研修・参加申請・受講状況を一括管理</div><div class="sub" style="margin-top:6px;opacity:.78">Version ${APP_VERSION}</div><div id="adminRoleLabel" class="sub" style="margin-top:4px"></div></div><div class="row"><a class="btn small" href="/video-manual">動画マニュアル</a><a class="btn small ownerOnly" href="/admin/video-manual">動画管理</a><a class="btn small" href="/admin/written-exam">本採用筆記試験</a><a class="btn small" href="/admin/written-exam?kind=violation">違反テスト</a><a class="btn small" href="/admin/written-exam?kind=academic">学科テスト</a><a class="btn small" href="/teacher/profile">名前変更</a><a class="btn small ownerOnly" style="display:none" href="/teacher/owner-register">教官として登録</a><a class="btn small" href="/passkey/admin">パスキー</a><button class="btn small" onclick="logout()">ログアウト</button><button id="siteManageButton" class="btn small ownerOnly" style="display:none" onclick="openManageMenu()">サイト管理</button> </div></div></div>
 <div id="msg"></div>
 <details class="card ownerOnly" id="adminAccountsPanel" style="margin:12px 0 16px;padding:15px;display:none">
  <summary style="font-weight:900;cursor:pointer;font-size:16px">🔐 教官アカウント管理</summary>
  <p class="sub" style="margin:12px 0">教官用Discordログインで自動登録され、管理者の承認後に利用できます。削除するとログインとパスキーが無効になります。</p>
  <div id="adminAccountsList" style="margin:12px 0">読み込み中...</div>
  <button class="btn small" type="button" onclick="loadAdminAccounts()">一覧を更新</button>
  <details style="display:none"><summary>旧個人ID登録（廃止）</summary>
   <div class="field"><label>ログインID</label><input id="newAdminUsername" placeholder="例: officer01"></div>
   <div class="field"><label>表示名</label><input id="newAdminName"></div>
   <div class="field"><label>初期パスワード（12文字以上）</label><input id="newAdminPassword" type="password"></div>
   <div class="notice">追加するアカウントの権限は一般管理者のみです。</div>
   <button class="btn small" type="button" onclick="createAdminAccount()">追加</button>
   <div id="adminAccountsMessage"></div>
  </details>
 </details>

 <div class="menuTabs dashMenu163">
<div class="dashGroup163">研修業務</div>
<button id="tabReservations" class="btn dark" type="button" onclick="showAdminSection('reservations')"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M5 5h14v16H5z M9 3h6v4H9z M8 11h8 M8 15h8"/></svg><span>予約一覧</span></button>
<button id="availabilityMenu224" class="btn" type="button" onclick="openAvailabilityFromMenu()"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18v15H3z M7 3v6 M17 3v6 M3 11h18 M12 13v6 M9 16h6"/></svg><span>空き時間登録</span></button>
<button id="tabCalendar" class="btn" type="button" onclick="showAdminSection('calendar')"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18v15H3z M7 3v6 M17 3v6 M3 11h18"/></svg><span>教官カレンダー</span></button>
<button id="tabRecords" class="btn" type="button" onclick="showAdminSection('records')"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M5 3h14v18H5z M8 8h8 M8 12h8 M8 16h5"/></svg><span>研修生カルテ</span></button>
<button id="tabExam321" class="btn" type="button" onclick="showAdminSection('exam321')">本採用試験管理</button>
<div class="dashGroup163">登録・管理</div>
<button id="tabPrograms" class="btn" type="button" onclick="showAdminSection('programs')"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 5h7v14H3z M14 5h7v14h-7z M12 5v14"/></svg><span>研修プログラム</span></button>
<button id="tabInstructors" class="btn" type="button" onclick="showAdminSection('instructors')"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z M9 12l2 2 4-4"/></svg><span>教官管理</span></button>
<button id="tabTrainees" class="btn" type="button" onclick="showAdminSection('trainees')"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M8 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M2 21v-3a6 6 0 0 1 12 0v3 M16 5a3 3 0 0 1 0 6 M17 15a5 5 0 0 1 5 5"/></svg><span>研修生管理</span></button>
<button id="tabSurveys" class="btn" type="button" onclick="showAdminSection('surveys')"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 3v18h17 M8 17v-5 M13 17V8 M18 17V5"/></svg><span>アンケート結果</span></button>
<button id="tabGraduates" class="btn" type="button" onclick="showAdminSection('graduates')"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M2 8l10-5 10 5-10 5z M6 10v7l6 3 6-3v-7"/></svg><span>全研修修了者・統計</span></button>
</div>

  <div id="exam321Section" style="display:none"><div class="section">本採用試験管理</div><div class="card"><input id="exam321Search" placeholder="氏名・教官・処理者・日付" oninput="renderExam321()"><select id="exam321Filter" onchange="renderExam321()"><option value="">全判定</option><option value="pass">合格</option><option value="fail">不合格</option></select><button class="btn" onclick="loadExam321()">更新</button><button class="btn" onclick="csvExam321()">CSV出力</button><div id="exam321Rows"></div></div><div class="card"><details><summary>操作履歴（最新500件）</summary><div id="exam321Audit"></div></details></div></div>
  <div id="graduatesSection" style="display:none">
   <div class="section">全研修修了者・統計</div>
   <div class="card"><div class="grid2"><div class="field"><label>修了日 開始</label><input id="gradFrom" type="date" onchange="renderGraduates()"></div><div class="field"><label>修了日 終了</label><input id="gradTo" type="date" onchange="renderGraduates()"></div></div>
   <div class="field"><label>研修生名検索</label><input id="gradSearch" oninput="renderGraduates()" placeholder="名前"></div>
   <div class="field"><label>並べ替え</label><select id="gradSort" onchange="renderGraduates()"><option value="recent">修了日が新しい順</option><option value="short">日数が短い順</option><option value="long">日数が長い順</option></select></div>
   <div class="row"><button class="btn small" onclick="loadGraduates()">更新</button><button class="btn small" onclick="exportGraduates()">CSV出力</button></div></div>
   <div id="gradStats"></div><div id="gradMonths"></div><details class="card"><summary style="cursor:pointer;font-weight:800;color:#102b46">研修別合格率・受講統計</summary><label>開始日 <input type="date" id="statsStart318"></label><label>終了日（含まない） <input type="date" id="statsEnd318"></label><button class="btn small" onclick="loadStats318()">集計</button><div id="stats318"></div></details><div id="gradList"></div>
  </div>
  <div id="instructorSection" style="display:none">
   <div class="section">教官管理</div>
   <div class="card"><div class="sub">教官登録はDiscord認証から申請してください。</div><a class="btn small" href="/teacher/profile">自分の教官名を変更</a><div id="ownerInstructorStatus185" class="sub" style="margin-top:8px"></div><div id="instructorMsg"></div></div>
   <div id="instructorList"><div class="empty">教官を読み込んでいます...</div></div>

   <div class="card" style="margin-top:12px;border:2px solid #d7ad45">
     <div class="between">
       <div>
         <div class="title" style="font-size:16px">教官実績・評価</div>
         <div class="sub" style="margin-top:5px">担当履歴と研修アンケートを自動集計。ランク昇格の判断材料として使えます。</div>
       </div>
       <button class="btn small" type="button" onclick="loadInstructorPerformance()">更新</button>
     </div>
     <div id="instructorPerformanceSummary" class="sub" style="margin-top:10px">集計中...</div>
     <div class="grid2"><div class="field"><label>実績開始日</label><input type="date" id="perfFrom317" onchange="loadInstructorPerformance()"></div><div class="field"><label>実績終了日</label><input type="date" id="perfTo317" onchange="loadInstructorPerformance()"></div></div><div id="instructorPerformanceList" style="margin-top:8px"><div class="empty">教官実績を読み込んでいます...</div></div>
   </div>

   <div class="card" style="margin-top:12px">
     <div class="title" style="font-size:16px">空き時間をまとめて登録</div>
     <div class="sub" style="margin:6px 0 10px">教官・日付範囲・時間帯を選ぶだけで、まとめて登録できます。</div>

     <div class="field">
       <label>教官 *</label>
       <select id="availabilityInstructor"><option value="">教官を選択...</option></select>
     </div>

     <div class="grid2">
       <div class="field"><label>開始日 *</label><input id="availabilityStartDate" type="date"></div>
       <div class="field"><label>終了日</label><input id="availabilityEndDate" type="date"></div>
     </div>

     <div class="sub" style="margin:2px 0 5px">登録方法</div>
     <div class="availabilityModeTabs">
       <button type="button" id="availabilityModeSlots" class="btn small dark">開始時刻を複数選ぶ</button>
       <button type="button" id="availabilityModeRange" class="btn small">時間帯で選ぶ</button>
     </div>

     <div id="availabilitySlotMode" style="margin-top:8px">
       <div class="sub" style="margin-bottom:5px">開始時刻をタップ（複数選択可）</div>
       <div id="availabilitySlotButtons" class="availabilitySlotButtons"></div>
       <div class="sub" style="margin-top:5px">例：21:00〜 / 21:30〜 / 22:00〜</div>
     </div>

     <div id="availabilityRangeMode" style="display:none;margin-top:8px">

     <div class="grid2" style="margin-top:7px">
       <div class="field"><label>開始時間 *</label><select id="availabilityStartTime"><option value="">選択</option><option value="00:00">00:00</option><option value="00:15">00:15</option><option value="00:30">00:30</option><option value="00:45">00:45</option><option value="01:00">01:00</option><option value="01:15">01:15</option><option value="01:30">01:30</option><option value="01:45">01:45</option><option value="02:00">02:00</option><option value="02:15">02:15</option><option value="02:30">02:30</option><option value="02:45">02:45</option><option value="03:00">03:00</option><option value="03:15">03:15</option><option value="03:30">03:30</option><option value="03:45">03:45</option><option value="04:00">04:00</option><option value="04:15">04:15</option><option value="04:30">04:30</option><option value="04:45">04:45</option><option value="05:00">05:00</option><option value="05:15">05:15</option><option value="05:30">05:30</option><option value="05:45">05:45</option><option value="06:00">06:00</option><option value="06:15">06:15</option><option value="06:30">06:30</option><option value="06:45">06:45</option><option value="07:00">07:00</option><option value="07:15">07:15</option><option value="07:30">07:30</option><option value="07:45">07:45</option><option value="08:00">08:00</option><option value="08:15">08:15</option><option value="08:30">08:30</option><option value="08:45">08:45</option><option value="09:00">09:00</option><option value="09:15">09:15</option><option value="09:30">09:30</option><option value="09:45">09:45</option><option value="10:00">10:00</option><option value="10:15">10:15</option><option value="10:30">10:30</option><option value="10:45">10:45</option><option value="11:00">11:00</option><option value="11:15">11:15</option><option value="11:30">11:30</option><option value="11:45">11:45</option><option value="12:00">12:00</option><option value="12:15">12:15</option><option value="12:30">12:30</option><option value="12:45">12:45</option><option value="13:00">13:00</option><option value="13:15">13:15</option><option value="13:30">13:30</option><option value="13:45">13:45</option><option value="14:00">14:00</option><option value="14:15">14:15</option><option value="14:30">14:30</option><option value="14:45">14:45</option><option value="15:00">15:00</option><option value="15:15">15:15</option><option value="15:30">15:30</option><option value="15:45">15:45</option><option value="16:00">16:00</option><option value="16:15">16:15</option><option value="16:30">16:30</option><option value="16:45">16:45</option><option value="17:00">17:00</option><option value="17:15">17:15</option><option value="17:30">17:30</option><option value="17:45">17:45</option><option value="18:00">18:00</option><option value="18:15">18:15</option><option value="18:30">18:30</option><option value="18:45">18:45</option><option value="19:00">19:00</option><option value="19:15">19:15</option><option value="19:30">19:30</option><option value="19:45">19:45</option><option value="20:00">20:00</option><option value="20:15">20:15</option><option value="20:30">20:30</option><option value="20:45">20:45</option><option value="21:00">21:00</option><option value="21:15">21:15</option><option value="21:30">21:30</option><option value="21:45">21:45</option><option value="22:00">22:00</option><option value="22:15">22:15</option><option value="22:30">22:30</option><option value="22:45">22:45</option><option value="23:00">23:00</option><option value="23:15">23:15</option><option value="23:30">23:30</option><option value="23:45">23:45</option></select></div>
       <div class="field"><label>終了時間 *</label><select id="availabilityEndTime"><option value="">選択</option><option value="24:00">24:00</option><option value="00:00">00:00</option><option value="00:15">00:15</option><option value="00:30">00:30</option><option value="00:45">00:45</option><option value="01:00">01:00</option><option value="01:15">01:15</option><option value="01:30">01:30</option><option value="01:45">01:45</option><option value="02:00">02:00</option><option value="02:15">02:15</option><option value="02:30">02:30</option><option value="02:45">02:45</option><option value="03:00">03:00</option><option value="03:15">03:15</option><option value="03:30">03:30</option><option value="03:45">03:45</option><option value="04:00">04:00</option><option value="04:15">04:15</option><option value="04:30">04:30</option><option value="04:45">04:45</option><option value="05:00">05:00</option><option value="05:15">05:15</option><option value="05:30">05:30</option><option value="05:45">05:45</option><option value="06:00">06:00</option><option value="06:15">06:15</option><option value="06:30">06:30</option><option value="06:45">06:45</option><option value="07:00">07:00</option><option value="07:15">07:15</option><option value="07:30">07:30</option><option value="07:45">07:45</option><option value="08:00">08:00</option><option value="08:15">08:15</option><option value="08:30">08:30</option><option value="08:45">08:45</option><option value="09:00">09:00</option><option value="09:15">09:15</option><option value="09:30">09:30</option><option value="09:45">09:45</option><option value="10:00">10:00</option><option value="10:15">10:15</option><option value="10:30">10:30</option><option value="10:45">10:45</option><option value="11:00">11:00</option><option value="11:15">11:15</option><option value="11:30">11:30</option><option value="11:45">11:45</option><option value="12:00">12:00</option><option value="12:15">12:15</option><option value="12:30">12:30</option><option value="12:45">12:45</option><option value="13:00">13:00</option><option value="13:15">13:15</option><option value="13:30">13:30</option><option value="13:45">13:45</option><option value="14:00">14:00</option><option value="14:15">14:15</option><option value="14:30">14:30</option><option value="14:45">14:45</option><option value="15:00">15:00</option><option value="15:15">15:15</option><option value="15:30">15:30</option><option value="15:45">15:45</option><option value="16:00">16:00</option><option value="16:15">16:15</option><option value="16:30">16:30</option><option value="16:45">16:45</option><option value="17:00">17:00</option><option value="17:15">17:15</option><option value="17:30">17:30</option><option value="17:45">17:45</option><option value="18:00">18:00</option><option value="18:15">18:15</option><option value="18:30">18:30</option><option value="18:45">18:45</option><option value="19:00">19:00</option><option value="19:15">19:15</option><option value="19:30">19:30</option><option value="19:45">19:45</option><option value="20:00">20:00</option><option value="20:15">20:15</option><option value="20:30">20:30</option><option value="20:45">20:45</option><option value="21:00">21:00</option><option value="21:15">21:15</option><option value="21:30">21:30</option><option value="21:45">21:45</option><option value="22:00">22:00</option><option value="22:15">22:15</option><option value="22:30">22:30</option><option value="22:45">22:45</option><option value="23:00">23:00</option><option value="23:15">23:15</option><option value="23:30">23:30</option><option value="23:45">23:45</option></select></div>
     </div>

     <div class="sub" style="margin:2px 0 5px">登録する曜日</div>
     <div class="availabilityWeekdays">
       <label><input type="checkbox" class="availabilityWeekday" value="1" checked>月</label>
       <label><input type="checkbox" class="availabilityWeekday" value="2" checked>火</label>
       <label><input type="checkbox" class="availabilityWeekday" value="3" checked>水</label>
       <label><input type="checkbox" class="availabilityWeekday" value="4" checked>木</label>
       <label><input type="checkbox" class="availabilityWeekday" value="5" checked>金</label>
       <label><input type="checkbox" class="availabilityWeekday" value="6" checked>土</label>
       <label><input type="checkbox" class="availabilityWeekday" value="0" checked>日</label>
     </div>
     </div>

     <button id="saveAvailabilityBtn" class="btn primary" type="button" style="width:100%;margin-top:10px">空き時間を登録</button>
     <div id="availabilityMsg"></div>
   </div>

   <div class="card" style="margin-top:12px">
     <div class="between">
       <div><div class="title" style="font-size:15px">登録済みの空き時間</div><div class="sub">今後の予定を一覧で確認できます。</div></div>
       <button type="button" class="btn small" onclick="loadInstructorAvailability()">更新</button>
     </div>
     <div id="availabilityList" style="margin-top:7px"><div class="empty">読み込み中...</div></div>
   </div>
 </div>

  <div id="programSection" style="display:none">
   <div class="section">研修プログラム管理</div>
   <div class="card">
     <div class="title" style="font-size:16px">研修プログラムを作成</div>
     <div class="sub" style="margin:6px 0 12px">このプログラム自体が、そのまま研修生の申請対象になります。</div>
     <div class="field"><label>研修名 *</label><input id="programName" maxlength="80" placeholder="例：学科1"></div>
     <div class="field"><label>フリー記入欄</label><textarea id="programDescription" maxlength="1000" placeholder="研修内容・注意事項など"></textarea></div>
     <div class="field"><label>担当できる最低教官ランク *</label>
       <select id="programMinInstructorRank">
         <option value="研修補佐">研修補佐以上</option>
         <option value="教官" selected>教官以上</option>
         <option value="上級教官">上級教官以上</option>
         <option value="主任教官">主任教官以上</option>
         <option value="統括教官">統括教官のみ</option>
       </select>
       <div class="sub" style="margin-top:5px">このランク以上の教官だけが担当候補になります。</div>
     </div>
     <button id="createProgramBtn" class="btn primary" type="button" style="width:100%">研修プログラムを作成</button>
     <div id="programMsg"></div>
   </div>
   <div id="programList"><div class="empty">研修プログラムを読み込んでいます...</div></div>
 </div>


 <div id="recordsSection" style="display:none">
   <div class="section">研修生カルテ</div>
   <div class="card">
     <div class="between">
       <div><div class="title" style="font-size:16px">研修生カルテ検索</div><div class="sub" style="margin-top:5px">受講履歴・再受講・試験結果・担当教官・引き継ぎメモをまとめて確認できます。</div></div>
       <button class="btn small" type="button" onclick="loadTraineeRecords()">更新</button>
     </div>
     <div class="field" style="margin-top:10px"><label>研修生</label><select id="recordTraineeSelect"><option value="">研修生を選択...</option></select></div>
   </div>
   <div id="traineeRecordView"><div class="empty">研修生を選択してください。</div></div>
 </div>

 <div id="calendarSection" style="display:none">
   <div class="section">教官カレンダー</div>
   <div class="card">
     <div class="between">
       <div><div class="title" style="font-size:16px">月間カレンダー</div><div class="sub" style="margin-top:5px">空き時間・休み／対応不可・予約済み研修をまとめて確認できます。</div></div>
       <button class="btn small" type="button" onclick="loadInstructorCalendar()">更新</button>
     </div>
     <div style="display:grid;grid-template-columns:auto 1fr auto;gap:8px;align-items:center;margin-top:10px">
       <button id="calendarPrevBtn" class="btn small" type="button">← 前月</button>
       <div id="calendarMonthLabel" style="text-align:center;font-weight:1000;font-size:17px"></div>
       <button id="calendarNextBtn" class="btn small" type="button">翌月 →</button>
     </div>
     <div class="field" style="margin-top:10px"><label>教官で絞り込み</label><select id="calendarInstructorFilter"><option value="">全教官</option></select></div>
   </div>
   <div id="instructorCalendarView"><div class="empty">カレンダーを読み込んでいます...</div></div>
   <div id="calendarDayDetail" class="card" style="margin-top:10px;display:none"></div>
 </div>

 <div id="reservationsSection">
   <div class="section">予約一覧</div>
   <div class="card">
     <div class="between">
       <div>
         <div class="title" style="font-size:16px">予約ステータス管理</div>
         
       </div>
       <button class="btn small" type="button" onclick="loadReservationControl()">更新</button>
     </div>
   </div>
   <div id="reservationDashboardFilterBar" class="adminDashboardFilter" style="display:none"><span id="reservationDashboardFilterLabel"></span><button class="btn small" type="button" onclick="clearDashboardReservationFilter()">絞り込み解除</button></div>
   <div id="reservationControlList"><div class="empty">予約一覧を読み込んでいます...</div></div>
   <details id="trainingHistoryFold" class="completedAdminBox historyFold"><summary class="completedAdminTitle">研修履歴</summary>
   <details class="completedAdminBox historyFold"><summary class="completedAdminHead"><div class="completedAdminTitle">受講済み履歴</div><div id="completedAdminCount" class="completedAdminCount">0</div></summary>
     <div id="completedAdminList"><div class="empty">受講済み履歴はありません。</div></div>
   </details>
   <details class="completedAdminBox historyFold" id="retakeHistoryBox"><summary class="completedAdminHead"><div class="completedAdminTitle">再受講履歴</div><div id="retakeAdminCount" class="completedAdminCount">0</div></summary>
     <div class="sub" style="margin-bottom:8px">現在も再受講が必要な記録だけを表示します。全研修修了済みの研修生は、過去の再受講記録が残っていても一覧・件数から除外します。</div>
     <div id="retakeAdminList"><div class="empty">再受講履歴はありません。</div></div>
   </details>
   <details class="completedAdminBox historyFold"><summary class="completedAdminHead"><div class="completedAdminTitle">希望日時超過履歴</div><div id="expiredAdminCount" class="completedAdminCount">0</div></summary>
     <div class="sub" style="margin-bottom:8px">期限切れになった過去申請です。再申請後は新しい申請だけが上の予約一覧に表示されます。</div>
     <div id="expiredAdminList"><div class="empty">希望日時超過の履歴はありません。</div></div>
   </details>
   </details>
   <details class="completedAdminBox historyFold"><summary class="completedAdminHead"><div class="completedAdminTitle">教官 実績ランキング</div></summary>
     <div class="sub">現在＋過去履歴＋アンケートを統合して自動集計</div>
     <div id="instructorRankingList" class="instructorRanking"><div class="empty">まだ実績はありません。</div></div>
   </details>
   <div class="completedAdminBox" style="display:none">
     <div class="completedAdminHead"><div class="completedAdminTitle">研修アンケート</div></div>
     <div id="surveySummary"><div class="empty">回答はまだありません。</div></div>
     <details style="margin-top:10px"><summary style="font-weight:900">回答一覧を見る</summary><div id="surveyAdminList"></div></details>
   </div>
 </div>

 <div id="surveySectionAdmin" style="display:none">
   <div class="section">アンケート結果</div><div class="card" id="surveyAnalysis322"></div>
   <div class="card">
     <div class="between">
       <div>
         <div class="title" style="font-size:17px">教官別評価</div>
         <div class="sub">研修生評価を集計</div>
       </div>
       <button class="btn small" type="button" onclick="loadAdminSurveys()">更新</button>
     </div>
     <div id="surveySummaryDedicated" style="margin-top:10px"><div class="empty">読み込み中...</div></div>
   </div>

   <div class="card" style="margin-top:10px">
     <div class="between">
       <div class="title" style="font-size:17px">回答一覧</div>
       <span id="surveyResponseCount" class="pill">0件</span>
     </div>
     <div id="surveyAdminListDedicated" style="margin-top:8px"><div class="empty">読み込み中...</div></div>
   </div>
 </div>

 <div id="traineeSection" style="display:none">
   <div class="section">研修生管理・TRAINEE MANAGEMENT</div><div id="traineeCounts168" class="traineeCounts168"></div>
   <div class="card"><input id="traineeSearch" placeholder="名前・Discord ID・所属で検索"></div>
   <div class="traineeControls168"><select id="traineeFilter168" aria-label="状態"><option value="all">すべて</option><option value="active">研修中</option><option value="urgent">期限間近</option><option value="expired">期限到達・超過</option><option value="done">修了済</option><option value="employed">在籍中</option><option value="retired">退職済み</option></select><select id="traineeSort168" aria-label="並べ替え"><option value="deadline">期限順</option><option value="progress">進捗順</option><option value="created">登録日順（新しい順）</option></select></div><div id="traineeDashboardFilterBar" class="adminDashboardFilter" style="display:none"><span id="traineeDashboardFilterLabel"></span><button class="btn small" type="button" onclick="clearDashboardTraineeFilter()">絞り込み解除</button></div>
   <div id="traineeList"><div class="empty">研修生情報を読み込んでいます...</div></div>
 </div>
</div><div class="footerNav"><a href="/">トップ</a><a class="active" href="/admin">管理画面</a></div></div>

<div id="manageModal" class="modal"><div class="sheet">
 <button class="btn small" style="float:right" onclick="closeManageMenu()">閉じる</button>
 <span class="badge">ADMIN TOOLS</span><div class="title" style="font-size:24px">サイト管理</div>
 <div class="sub" style="margin:4px 0 8px">システム更新・ビルド確認などの管理機能</div>
 
<div class="card" style="margin-bottom:12px;border:2px solid #d7ad45">
  <div class="between">
    <div>
      <div class="title">メンテナンスモード</div>
      <div class="sub" style="margin-top:4px">教官・研修生の利用を一時停止します。管理者は操作可能です。</div>
    </div>
    <span id="maintenanceStatusBadge" class="pill">確認中...</span>
  </div>
  <div id="maintenanceStatusText" class="sub" style="margin-top:10px">状態を確認しています...</div><div class="field"><label>実施理由（利用者に公開）</label><textarea id="maintenanceReason324" maxlength="300" rows="2" placeholder="システム更新作業など"></textarea></div><div class="field"><label>終了予定（日本時間・任意）</label><input id="maintenanceEnd324" type="datetime-local"><div class="sub">終了予定は案内用です。解除は管理者が行います。</div></div>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:12px">
    <button id="maintenanceOffBtn" class="btn" type="button" onclick="setMaintenanceMode(false)">通常運用（OFF）</button>
    <button id="maintenanceOnBtn" class="btn danger" type="button" onclick="setMaintenanceMode(true)">🛠️ メンテナンス ON</button>
  </div>
  <div id="maintenanceMsg" style="margin-top:8px"></div>
</div>

<div class="section">GitHubアップロード</div>
   <div class="card" style="border:2px solid #d7ad45">
     <div class="title" style="font-size:16px">ZIPで一括更新</div>
     <div class="sub" style="margin:4px 0 8px">修正版ZIPを選択してGitHubへ反映します。親フォルダは自動で除去します。</div>
     <div id="zipUploadMsg"></div>
     <div class="field"><label>修正版ZIP *</label><input id="zipFile" type="file" accept=".zip,application/zip"></div>
     <div class="sub" id="zipFileInfo" style="margin:-4px 0 10px">ZIP未選択</div>
     <button id="zipUploadBtn" type="button" class="btn primary" style="width:100%" onclick="uploadZipToGitHub()">ZIPの中身をGitHubへ更新</button>
   </div>


 <div class="card ownerOnly" id="updateAnnouncementPanel" style="margin:12px 0;padding:15px;display:none">
  <div class="title">📢 Discord更新履歴</div>
  <div class="sub">Version ${APP_VERSION}｜投稿は確認ボタンを押した場合のみ実行します。重複投稿は防止します。</div>
  <button type="button" class="btn small" onclick="postVersionAnnouncement()">Discordへ更新履歴を投稿</button>
  <div id="updateAnnouncementResult" role="status" style="margin-top:8px"></div>
 </div>

<div class="section">システム管理・保守・監査</div><div class="card ownerOnly" style="display:none"><div class="title">システム状態・整合性</div><div class="sub">診断は読み取り専用です。異常を自動修正しません。</div><button class="btn small" type="button" onclick="loadSystem324()">状態を確認・更新</button> <button class="btn small" type="button" onclick="cleanupSystem324()">期限切れセッション整理</button><pre id="systemDiag324" style="white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;font-size:13px">未確認</pre><details><summary>メンテナンス履歴（最新30件）</summary><pre id="systemHistory324" style="white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;font-size:12px"></pre></details><details><summary>HTTPエラー記録（最新50件）</summary><pre id="systemErrors324" style="white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;font-size:12px"></pre></details><details><summary>R2バックアップ一覧（最大30件）</summary><pre id="systemBackups324" style="white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;font-size:12px"></pre></details></div>
<div class="ownerOnly" style="display:none"><details class="card"><summary style="cursor:pointer;font-weight:800;color:#102b46">バックアップ</summary><button class="btn small" onclick="backupNow318()">手動バックアップ</button><div id="backup318"></div></details></div><div class="ownerOnly" style="display:none"><details class="card"><summary style="cursor:pointer;font-weight:800;color:#102b46">操作監査ログ（管理者専用）</summary><button class="btn small" onclick="loadAudit317(0)">最新100件</button><button class="btn small" onclick="loadAudit317(auditBefore317)">次の100件</button><div id="audit317"></div></details></div>
<details id="manageOtherTools" class="card" style="margin-top:12px;padding:10px">
<summary style="cursor:pointer;font-weight:800">その他の管理機能</summary>
<div style="margin-top:10px">
<div class="card" style="margin-bottom:12px">
  <div class="title">研修ポリシー管理</div>
  <div class="sub" style="margin-top:4px">研修生が申請前に確認・同意する内容です。</div>
  <textarea id="adminTrainingPolicy" rows="13" style="width:100%;margin-top:10px;line-height:1.6" placeholder="研修ポリシー"></textarea>
  <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
    <button class="btn small" type="button" onclick="loadAdminTrainingPolicy()">読み込む</button>
    <button class="btn primary small" type="button" onclick="saveAdminTrainingPolicy()">変更を保存</button>
  </div>
  <div id="adminTrainingPolicyMsg" class="sub" style="margin-top:8px"></div>
</div>
<div class="card" style="margin-bottom:12px">
  <div class="title">Discord 研修申請通知</div>
  <div class="sub" style="margin-top:4px">研修申請Webhookと「@学科講師」自動メンションの接続状態を確認できます。</div>
  <div id="discordWebhookStatus" style="margin-top:10px;font-weight:900">確認中...</div>
  <div id="discordBotStatus" style="margin-top:6px;font-weight:900">確定DM Bot：確認中...</div>
  <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
    <button id="checkDiscordWebhookBtn" class="btn small" type="button">設定を確認</button>
    <button id="testDiscordWebhookBtn" class="btn primary small" type="button">テスト通知を送る</button>
  </div>
  <div id="discordWebhookMsg" style="margin-top:8px"></div>
</div>

<div class="card" style="margin-bottom:12px;border:1px solid #d7ad45">
  <div class="title">教官 空き時間登録の催促</div>
  <div class="sub" style="margin-top:4px">指定日に「空き時間」も「休み／対応不可」も登録していない教官だけを確認し、Discordへまとめて催促できます。</div>
  <div class="field" style="margin-top:10px">
    <label>確認する日付</label>
    <input id="availabilityReminderDate" type="date">
  </div>
  <div id="availabilityReminderStatus" class="sub" style="margin:8px 0">未確認</div>
  <div style="display:flex;gap:8px;flex-wrap:wrap">
    <button class="btn small" type="button" onclick="checkMissingAvailability()">未登録を確認</button>
    <button class="btn primary small" type="button" onclick="sendMissingAvailabilityReminderNow()">Discordで催促</button>
  </div>
  <div class="sub" style="margin-top:8px">自動催促：毎日18:00に翌日分を確認し、空き時間・休み設定のどちらもない教官だけ通知します。</div>
  <div id="availabilityReminderMsg" style="margin-top:8px"></div>
</div>

<div class="card ownerOnly" style="margin-bottom:12px;border:1px solid #e3a6a0;background:#fff8f7">
  <div class="title" style="color:#9d2d24">アンケート結果管理</div>
  <div class="sub" style="margin-top:4px">回答削除。元に戻せません。</div>
  <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
    <button class="btn small" type="button" onclick="loadSurveyDeleteManager()">読込</button>
  </div>
  <div id="surveyDeleteManagerList" style="margin-top:8px">
    <div class="empty">「読込」を押してください。</div>
  </div>
  <button class="btn small" style="width:100%;margin-top:10px;border-color:#d97b73;color:#9d2d24" type="button" onclick="deleteAllSurveyResults()">全件削除</button>
</div>

<div class="section">その他のGitHubアップロード</div>
<div class="card">
   <div class="card" style="border:2px solid #0b4fa3">
   <div class="title" style="font-size:16px">worker.jsとして更新</div>
   <div class="sub" style="margin:6px 0 12px">修正版JSを選ぶと、元のファイル名に関係なく本番の worker.js を上書きします。</div>
   <div id="workerUploadMsg"></div>
   <div class="field"><label>修正版JSファイル *</label><input id="workerFile" type="file" accept=".js,text/javascript"></div>
   <button id="workerUploadBtn" type="button" class="btn primary" style="width:100%">worker.jsとして更新</button>
 </div>

 <div class="title" style="font-size:16px">ファイルをGitHubへ送信</div>
   <div class="sub" style="margin:6px 0 12px">選択したファイルをリポジトリの main ブランチへ直接コミットします。</div>
   <div id="gitMsg"></div>
   <div class="field"><label>アップロードするファイル *（複数選択可）</label><input id="gitFile" type="file" multiple><div class="sub" id="gitFileInfo" style="margin-top:6px">ファイル未選択</div></div>
   <div class="field"><label>GitHub上の保存先フォルダ</label><input id="gitPath" placeholder="例：updates/（空欄ならルート直下）"><div class="sub" style="margin-top:6px">選択した各ファイルは元のファイル名のまま保存します。</div></div>
   <div class="field"><label>コミットメッセージ</label><input id="gitCommit" value="admin upload: update files" maxlength="120"></div>
   <button class="btn primary" id="gitUploadBtn" style="width:100%" onclick="uploadToGitHub()">GitHubへまとめてアップロード</button>
 </div>

 <div class="section">Cloudflareビルド状況</div>
 <div class="card">
   <div class="between"><div><div class="title" style="font-size:16px">最新ビルド</div><div class="sub" id="buildCommit">GitHubの最新コミットを確認します</div></div><button class="btn small" id="buildRefreshBtn" onclick="loadBuildStatus(true)">更新</button></div>
   <div id="buildStatus" class="notice" style="margin-top:8px">未確認</div>
   <div class="sub" id="buildChecks" style="line-height:1.7"></div>
 </div>


</div>
</details>
</div></div>
<div id="trainingModal" class="modal"><div class="sheet">
 <button class="btn small" style="float:right" onclick="closeTraining()">閉じる</button>
 <div class="title" id="trainingModalTitle">研修を追加</div>
 <div class="sub" style="margin:5px 0 12px">研修内容はシンプルに登録できます。</div>
 <div id="trainingMsg"></div>
 <input type="hidden" id="trainingId">

 <div class="field"><label>研修名 *</label><input id="title" maxlength="80" placeholder="例：交通取締研修"></div>
 <div class="field"><label>フリー記入欄</label><textarea id="description" maxlength="1000" placeholder="研修内容、注意事項など自由に記入"></textarea></div>
 <div class="field"><label>担当者</label><select id="instructor"><option value="">担当者なし</option></select></div>

 <button id="trainingSaveBtn" type="button" class="btn primary" style="width:100%">保存する</button>
</div></div>

<div id="resModal" class="modal"><div class="sheet"><button class="btn small" style="float:right" onclick="closeReservations()">閉じる</button><div class="title" id="resTitle">参加者管理</div><div id="resActionMsg"></div>
  <div id="resList"></div></div></div>
<div id="adminProgressModal" class="modal">
  <div class="modalCard">
    <div class="adminProgressTop">
      <div class="between">
        <div>
          <span class="goldTag">PROGRESS</span>
          <div class="title" style="margin-top:4px">研修進捗表</div>
        </div>
        <button type="button" class="btn small" onclick="closeAdminProgress()">閉じる</button>
      </div>
    </div>
    <div id="adminProgressBody"><div class="empty">読み込み中...</div></div>
  </div>
</div>
<div id="traineeModal" class="modal"><div class="sheet">
 <button class="btn small" style="float:right" onclick="closeTraineeDetail()">閉じる</button>
 <span class="badge">TRAINEE</span><div class="title" id="traineeDetailTitle">研修生詳細</div>
 <div id="traineeDetail"><div class="empty">読み込み中...</div></div>
</div></div>`;

const ADMIN_SCRIPT = String.raw`
${COURSE_MANUAL_CLIENT_325}
let activeTrainingTitle325="";
function instructorCourseManual325(title){const manual=courseManualForTitle325(title,courseManuals325);return manual?courseManualMarkup325(manual,true):"";}

let adminPassword='', trainings=[], activeTrainingId=null, buildTimer=null, currentAdminRole='instructor';
const labels={pending:'承認待ち',reserved:'予約確定',completed:'受講済み',retake:'再受講',absent:'欠席',cancelled:'キャンセル',expired:'希望日時超過'};




function updateJstCurrentTime(prefix){
 const parts=new Intl.DateTimeFormat('ja-JP',{
   timeZone:'Asia/Tokyo',
   year:'numeric',month:'2-digit',day:'2-digit',
   weekday:'short',
   hour:'2-digit',minute:'2-digit',second:'2-digit',
   hour12:false
 }).formatToParts(new Date());

 const get=t=>parts.find(x=>x.type===t)?.value||'';
 const timeEl=document.getElementById(prefix+'CurrentTime');
 const dateEl=document.getElementById(prefix+'CurrentDate');

 if(timeEl)timeEl.textContent=get('hour')+':'+get('minute')+':'+get('second');
 if(dateEl)dateEl.textContent=
   get('year')+'/'+get('month')+'/'+get('day')+'（'+get('weekday')+'）';
}

function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function auth(){const h={'content-type':'application/json'};if(adminPassword)h['x-admin-password']=adminPassword;return h}
function msg(t,c){const e=document.getElementById('msg');e.innerHTML='<div class="notice '+c+'">'+esc(t)+'</div>';setTimeout(()=>e.innerHTML='',3500)}
async function login(){
 const btn=document.getElementById('adminLoginBtn');
 const password=document.getElementById('password').value;
 const username=document.getElementById('adminUsername').value.trim();
 if(!password){document.getElementById('loginMsg').innerHTML='<div class="notice error">管理パスワードを入力してください</div>';return}
 btn.disabled=true;btn.textContent='確認中...';
 try{
   const r=await fetch('/api/admin/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username,password})});
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     document.getElementById('loginMsg').innerHTML='<div class="notice error">'+(r.status===401?'パスワードが違います':'ログイン処理に失敗しました（HTTP '+r.status+'）')+'</div>';
     return;
   }
   adminPassword="";showAdmin();await loadCurrentAdminRole();await loadAdmin();await loadReservationControl();
 await loadAdminSurveys();scheduleAdminInitialRefresh();
 }finally{btn.disabled=false;btn.textContent='管理画面を開く'}
}
async function logout(){
 adminPassword='';
 await fetch('/api/admin/logout',{method:'POST'}).catch(()=>{});
 location.href='/';
}
function showAdmin(){document.getElementById('loginView').style.display='none';document.getElementById('adminView').style.display='block'}
async function loadCurrentAdminRole(){
 const r=await fetch('/api/admin/role');const d=await r.json().catch(()=>({}));
 currentAdminRole=r.ok&&d.role==='owner'?'owner':'instructor';
 if(currentAdminRole!=='owner')closeManageMenu();
 document.querySelectorAll('.ownerOnly').forEach(el=>el.style.display=currentAdminRole==='owner'?'':'none');
 const label=document.getElementById('adminRoleLabel');if(label)label.textContent=currentAdminRole==='owner'?'システム管理者':'教官';
 if(currentAdminRole==='owner')await loadAdminAccounts();
 
}
async function postVersionAnnouncement(){
 if(!confirm('Version ${APP_VERSION} の更新履歴をDiscordへ投稿しますか？'))return;
 const out=document.getElementById('updateAnnouncementResult');
 out.textContent='送信中…';
 try{
  const r=await fetch('/api/admin/version-announcement',{method:'POST',headers:{'content-type':'application/json'}});
  const d=await r.json();
  out.textContent=!r.ok?'送信失敗：'+(d.error||d.reason||r.status):d.announced?'Discordへの投稿が完了しました。':d.reason==='already_locked_or_announced'?'このバージョンは投稿済み、または送信処理中です。':'投稿されませんでした：'+(d.reason||'不明');
 }catch(e){out.textContent='通信エラー：'+e.message}
}
async function loadAdminAccounts(){
 const el=document.getElementById('adminAccountsList');if(!el)return;
 try{
 const r=await fetch('/api/admin/accounts');if(!r.ok)throw Error('取得失敗');
 const d=await r.json();el.replaceChildren();
 const accounts=(d.accounts||[]).sort((a,b)=>Number(b.role==='owner')-Number(a.role==='owner'));
 for(const a of accounts){
 const row=document.createElement('div');row.style.cssText='display:flex;align-items:center;gap:8px;padding:7px 0;border-bottom:1px solid #ddd';
 const info=document.createElement('div');info.style.cssText='flex:1;min-width:0;overflow-wrap:anywhere';
 const name=document.createElement('div');name.style.cssText='font-size:14px;font-weight:700';name.textContent=a.display_name;
 const state=document.createElement('div');state.style.cssText='font-size:11px;color:'+(a.active?'#187447':'#946200');state.textContent=(a.role==='owner'?'システム管理者 ／ ':'')+(a.active?'● 有効':a.registration_submitted?'● 承認待ち':'● 申請未完了・停止中');info.append(name,state);row.append(info);
 const button=(label,action,color)=>{const b=document.createElement('button');b.type='button';b.className='btn small';b.style.cssText='font-size:11px;padding:5px 8px;min-height:32px;white-space:nowrap;color:'+color;b.textContent=label;b.onclick=()=>changeAdminAccount(a.id,action,a.display_name,a.instructor_rank);row.append(b)};
 if(a.role==='owner'){const lock=document.createElement('span');lock.className='sub';lock.style.fontSize='11px';lock.textContent='🔒 保護';row.append(lock)}else{if(!a.active&&a.registration_submitted)button('承認','enable','#187447');button('削除','delete','#b42318')}
 el.append(row);
 }if(!accounts.length)el.textContent='登録なし';
 }catch(e){el.textContent='管理者一覧を取得できませんでした';}
}
async function createAdminAccount(){
 const b={username:document.getElementById('newAdminUsername').value.trim(),display_name:document.getElementById('newAdminName').value.trim(),password:document.getElementById('newAdminPassword').value,role:'manager'};
 const r=await fetch('/api/admin/accounts',{method:'POST',headers:auth(),body:JSON.stringify(b)});const d=await r.json();document.getElementById('adminAccountsMessage').textContent=r.ok?'追加しました':(d.error||'登録失敗');if(r.ok){document.getElementById('newAdminPassword').value='';await loadAdminAccounts()}
}
function chooseInstructorRank3281(displayName,initialRank){
 return new Promise(resolve=>{
   const dialog=document.createElement('dialog');
   dialog.setAttribute('aria-labelledby','rankApprovalTitle3281');
   dialog.style.cssText='width:calc(100% - 32px);max-width:440px;max-height:calc(100dvh - 32px);overflow:auto;padding:22px;margin:auto;border:1px solid #cfd8e3;border-radius:16px;box-shadow:0 20px 56px rgba(7,27,51,.3);background:#fff;color:#0b1726;box-sizing:border-box';
   dialog.innerHTML='<form><h2 id="rankApprovalTitle3281" style="margin:0 0 10px;font-size:20px;color:#102b46">教官アカウント承認</h2><div id="rankApprovalName3281" style="font-weight:800;overflow-wrap:anywhere;margin-bottom:12px"></div><p class="sub" style="margin:0 0 15px">教官ランクを選択して承認してください。</p><div class="field"><label for="rankApprovalSelect3281">教官ランク</label><select id="rankApprovalSelect3281" style="width:100%;min-height:48px;font-size:16px"></select></div><label style="display:flex;align-items:flex-start;gap:10px;font-size:13px;line-height:1.6;margin:15px 0 20px"><input id="rankApprovalRelink3281" type="checkbox" style="appearance:auto;width:20px;height:20px;min-width:20px;margin:2px 0 0;padding:0;flex:none"> <span>同名の未連携教官が存在する場合、本人確認済みとして過去の研修実績を引き継ぐ</span></label><div style="display:flex;gap:10px"><button type="button" class="btn" id="rankApprovalCancel3281" style="flex:1;min-height:44px">キャンセル</button><button type="submit" class="btn primary" style="flex:1;min-height:44px">承認する</button></div></form>';
   const form=dialog.querySelector('form'),select=dialog.querySelector('#rankApprovalSelect3281'),relinkCheck=dialog.querySelector('#rankApprovalRelink3281'),cancel=dialog.querySelector('#rankApprovalCancel3281');
   dialog.querySelector('#rankApprovalName3281').textContent=String(displayName||'教官');
   for(const rank of INSTRUCTOR_RANKS){const opt=document.createElement('option');opt.value=rank;opt.textContent=rank;select.append(opt)}
   select.value=normalizeInstructorRank(initialRank);
   let done=false;
   const finish=value=>{if(done)return;done=true;if(dialog.open)dialog.close();dialog.remove();resolve(value)};
   cancel.onclick=()=>finish(null);
   form.onsubmit=e=>{e.preventDefault();if(!INSTRUCTOR_RANKS.includes(select.value))return;finish({rank:select.value,relink:relinkCheck.checked})};
   dialog.addEventListener('cancel',e=>{e.preventDefault();finish(null)});
   dialog.addEventListener('close',()=>finish(null));
   document.body.append(dialog);
   try{dialog.showModal();cancel.focus()}catch(e){dialog.remove();alert('ランク選択画面を開けませんでした。ページを更新してください。');resolve(null)}
 });
}
async function changeAdminAccount(id,action,displayName,initialRank){
 if(action!=='enable'&&!confirm(action==='delete'?'この教官アカウントを削除しますか？ログインとパスキーが無効になります。研修記録は保持します。':action==='disable'?'この管理者を利用停止し、ログイン中の端末もログアウトさせますか？':'パスワードを再設定しますか？'))return;
 const password=action==='password'?prompt('新しいパスワード（12文字以上）'):null;if(action==='password'&&password===null)return;
 let rank=null,relink=false;
 if(action==='enable'){const choice=await chooseInstructorRank3281(displayName,initialRank);if(!choice)return;rank=choice.rank;relink=choice.relink;}

 const r=await fetch(id<0?'/api/admin/instructors/discord-link':'/api/admin/accounts/'+id+'/'+action,{method:'POST',headers:auth(),body:JSON.stringify(id<0?{id:-id,discord_user_id:''}:{password,rank,relink})});const d=await r.json();if(!r.ok)alert(d.error||'失敗しました');await loadAdminAccounts();
}
function showInitialAdminSetup(){
 document.getElementById('adminSetupArea').innerHTML='<div class="notice">初回のみ、従来の管理パスワードで最初のシステム管理者を登録します。登録後、共通パスワードではログインできません。</div><div class="field"><label>従来の管理パスワード</label><input id="legacyAdminPassword" type="password"></div><div class="field"><label>新しいログインID（英数字3文字以上）</label><input id="setupAdminUsername"></div><div class="field"><label>新しい個人パスワード（12文字以上）</label><input id="setupAdminPassword" type="password"></div><button class="btn dark" onclick="setupInitialAdmin()">初回登録</button>';
}
async function setupInitialAdmin(){
 const b={legacy_password:document.getElementById('legacyAdminPassword').value,username:document.getElementById('setupAdminUsername').value.trim(),password:document.getElementById('setupAdminPassword').value};
 const r=await fetch('/api/admin/setup',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)});const d=await r.json();alert(r.ok?'登録しました。個人IDでログインしてください。':(d.error||'登録できませんでした'));if(r.ok)document.getElementById('adminSetupArea').innerHTML='';
}
let adminInitialRefreshTimer1=null;
let adminInitialRefreshTimer2=null;
function scheduleAdminInitialRefresh(){
 if(adminInitialRefreshTimer1)clearTimeout(adminInitialRefreshTimer1);
 if(adminInitialRefreshTimer2)clearTimeout(adminInitialRefreshTimer2);
 adminInitialRefreshTimer1=setTimeout(async()=>{
   try{await loadAdmin();await loadReservationControl()}catch(_){}
 },1200);
 adminInitialRefreshTimer2=setTimeout(async()=>{
   try{await loadAdmin();await loadReservationControl()}catch(_){}
 },3200);
}

async function claimDiscordOwner(){
 const password=document.getElementById('discordLegacyPass')?.value||'';
 const r=await fetch('/api/admin/discord/claim-owner',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({legacy_password:password})});
 const d=await r.json().catch(()=>({}));alert(d.message||d.error||'登録に失敗しました');if(r.ok)location.href='/admin/discord/login';
}
async function restoreAdmin(){
 const params=new URLSearchParams(location.search);
 const status=document.getElementById('discordLoginStatus');
 if(status&&params.has('discord_claim')){
  status.innerHTML='初回のみ、従来の管理パスワードでシステム管理者として承認してください。<div class="field"><input type="password" id="discordLegacyPass" placeholder="従来の管理パスワード"></div><button type="button" class="btn dark" onclick="claimDiscordOwner()">最初の管理者として登録</button>';
 }
 if(status&&params.has('discord_pending'))status.textContent='Discord認証が完了しました。管理者の承認をお待ちください。';
 if(status&&params.has('discord_error'))status.textContent='Discord認証に失敗しました。設定とリダイレクトURLを確認してください。';
 const r=await fetch('/api/admin/check');
 if(r.ok){showAdmin();await loadCurrentAdminRole();await loadAdmin();await loadReservationControl();scheduleAdminInitialRefresh()}
}

async function loadAdminTrainingPolicy(){
 const el=document.getElementById('adminTrainingPolicy'),msg=document.getElementById('adminTrainingPolicyMsg');
 if(!el)return;
 if(msg)msg.textContent='読み込み中...';
 try{
  const r=await fetch('/api/admin/training-policy',{headers:auth()});
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error();
  el.value=String(d.body||'');
  if(msg)msg.textContent='読み込みました';
 }catch(_){if(msg)msg.textContent='⚠️ 読み込めませんでした';}
}
async function saveAdminTrainingPolicy(){
 const el=document.getElementById('adminTrainingPolicy'),msg=document.getElementById('adminTrainingPolicyMsg');
 if(!el)return;
 const body=el.value.trim();
 if(body.length<20){if(msg)msg.textContent='⚠️ 本文が短すぎます';return;}
 try{
  const r=await fetch('/api/admin/training-policy',{method:'PUT',headers:auth(),body:JSON.stringify({body})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(d.error||'save failed');
  if(msg)msg.textContent='✅ 保存しました';
 }catch(_){if(msg)msg.textContent='⚠️ 保存できませんでした';}
}

async function checkDiscordWebhookStatus(){
 const el=document.getElementById('discordWebhookStatus');
 const msg=document.getElementById('discordWebhookMsg');
 if(!el)return;
 el.textContent='確認中...';
 if(msg)msg.innerHTML='';
 try{
   const r=await fetch('/api/admin/discord-training-webhook/status',{headers:auth()});
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     el.textContent='⚠️ 確認できません';
     if(msg)noticeIn('discordWebhookMsg',d.error||'Webhook設定を確認できませんでした','error');
     return;
   }
   if(!d.configured){
     el.textContent='❌ Discord通知：未設定';
   }else if(!d.role_configured){
     el.textContent='⚠️ Discord通知：設定済み ／ @学科講師：未設定';
   }else{
     el.textContent='✅ Discord通知：設定済み ／ @学科講師：自動メンションON';
   }

   const botEl=document.getElementById('discordBotStatus');
   if(botEl){
     const br=await fetch('/api/admin/discord-bot/status',{headers:auth()});
     const bd=await br.json().catch(()=>({}));
     botEl.textContent=(br.ok&&bd.configured)?'✅ 確定DM Bot：設定済み':'❌ 確定DM Bot：未設定';
   }
 }catch(_){
   el.textContent='⚠️ 確認できません';
   const botEl=document.getElementById('discordBotStatus');
   if(botEl)botEl.textContent='⚠️ 確定DM Bot：確認できません';
 }
}

async function testDiscordWebhook(){
 const btn=document.getElementById('testDiscordWebhookBtn');
 if(btn){btn.disabled=true;btn.textContent='送信中...'}
 try{
   const r=await fetch('/api/admin/discord-training-webhook/test',{method:'POST',headers:auth()});
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     noticeIn('discordWebhookMsg',(d.error||'テスト通知に失敗しました')+(d.status?'（Discord HTTP '+d.status+'）':''),'error');
     return;
   }
   noticeIn('discordWebhookMsg','Discordへテスト通知を送信しました。','success');
 }catch(_){
   noticeIn('discordWebhookMsg','テスト通知に失敗しました。','error');
 }finally{
   if(btn){btn.disabled=false;btn.textContent='テスト通知を送る'}
 }
}
function openManageMenu(){if(currentAdminRole!=='owner'||!document.getElementById('manageModal'))return;document.getElementById('manageOtherTools').open=false;setTimeout(checkDiscordWebhookStatus,150);setTimeout(loadAdminTrainingPolicy,150);setTimeout(loadSurveyDeleteManager,150);setTimeout(loadMaintenanceMode,120);setTimeout(loadSystem324,150);setTimeout(initAvailabilityReminderDate,120);document.getElementById('manageModal').classList.add('open');setTimeout(()=>loadBuildStatus(),150)}
function jstDateInputOffset(days){
  const d=new Date(Date.now()+9*60*60*1000+Number(days||0)*86400000);
  return d.getUTCFullYear()+'-'+String(d.getUTCMonth()+1).padStart(2,'0')+'-'+String(d.getUTCDate()).padStart(2,'0');
}
function initAvailabilityReminderDate(){
  const el=document.getElementById('availabilityReminderDate');
  if(el && !el.value)el.value=jstDateInputOffset(1);
}
async function checkMissingAvailability(){
  initAvailabilityReminderDate();
  const date=document.getElementById('availabilityReminderDate')?.value||jstDateInputOffset(1);
  const status=document.getElementById('availabilityReminderStatus');
  const msg=document.getElementById('availabilityReminderMsg');
  if(status)status.textContent='確認中...';
  if(msg)msg.innerHTML='';
  try{
    const r=await fetch('/api/admin/instructor-availability/missing?date='+encodeURIComponent(date),{headers:auth(),cache:'no-store'});
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error(d.error||'確認に失敗しました');
    if(!d.count){
      status.textContent=date+'：未登録の教官はいません。';
      return d;
    }
    status.textContent=date+'：未登録 '+d.count+'名';
    if(msg)msg.innerHTML='<div class="notice">'+d.missing.map(x=>'・'+esc(x)).join('<br>')+'</div>';
    return d;
  }catch(e){
    if(status)status.textContent='確認エラー';
    if(msg)msg.innerHTML='<div class="notice error">'+esc(String(e?.message||e))+'</div>';
    return null;
  }
}
async function sendMissingAvailabilityReminderNow(){
  initAvailabilityReminderDate();
  const date=document.getElementById('availabilityReminderDate')?.value||jstDateInputOffset(1);
  const current=await checkMissingAvailability();
  if(!current)return;
  if(!current.count){
    alert('未登録の教官はいません。');
    return;
  }
  if(!confirm(date+' の空き時間未登録教官 '+current.count+'名へ、Discordで催促しますか？'))return;
  const msg=document.getElementById('availabilityReminderMsg');
  if(msg)msg.innerHTML='<div class="notice">Discordへ送信中...</div>';
  try{
    const r=await fetch('/api/admin/instructor-availability/remind',{
      method:'POST',
      headers:auth(),
      body:JSON.stringify({date})
    });
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error(d.error||'送信に失敗しました');
    if(d.reason==='no_missing'){
      if(msg)msg.innerHTML='<div class="notice success">未登録の教官はいません。</div>';
      return;
    }
    if(msg)msg.innerHTML='<div class="notice success">✅ '+date+' の未登録教官 '+(d.missing?.length||0)+'名へ催促を送信しました。</div>';
  }catch(e){
    if(msg)msg.innerHTML='<div class="notice error">'+esc(String(e?.message||e))+'</div>';
  }
}
async function loadMaintenanceMode(){
 const badge=document.getElementById('maintenanceStatusBadge'),out=document.getElementById('maintenanceStatusText');if(!badge||!out)return;
 try{
 const r=await fetch('/api/admin/maintenance',{cache:'no-store',headers:auth()});const d=await r.json();if(!r.ok)throw Error(d.error||'取得失敗');
 badge.textContent=d.enabled?'メンテナンス中':'通常運用';badge.style.background=d.enabled?'#fdeaea':'#e6f6ed';badge.style.color=d.enabled?'#b42318':'#147d43';
 out.textContent=d.enabled?'教官・研修生は利用停止中。管理者は利用できます。':'通常運用中です。';
 document.getElementById('maintenanceReason324').value=d.reason||'';
 document.getElementById('maintenanceEnd324').value=d.end_at?new Date(Date.parse(d.end_at)+9*3600000).toISOString().slice(0,16):'';
 document.getElementById('maintenanceOnBtn').textContent=d.enabled?'設定を更新':'メンテナンス ON';document.getElementById('maintenanceOffBtn').disabled=!d.enabled;
 }catch(e){badge.textContent='状態取得失敗';out.textContent=e.message}
}
async function setMaintenanceMode(enabled){
 const reason=document.getElementById('maintenanceReason324').value.trim(),end=document.getElementById('maintenanceEnd324').value;
 if(enabled&&!reason){alert('実施理由を入力してください');return}
 if(!confirm(enabled?'教官・研修生の利用を停止し、設定を保存しますか？':'メンテナンスを解除しますか？'))return;
 const el=document.getElementById('maintenanceMsg');const buttons=[document.getElementById('maintenanceOnBtn'),document.getElementById('maintenanceOffBtn')];buttons.forEach(b=>b.disabled=true);
 try{
 const r=await fetch('/api/admin/maintenance',{method:'POST',headers:auth(),body:JSON.stringify({enabled,reason,end_at:end?new Date(end+':00+09:00').toISOString():''})});const d=await r.json();if(!r.ok)throw Error(d.error||'切替失敗');
 el.textContent=enabled?'メンテナンス設定を保存しました。':'通常運用に戻しました。';await loadSystem324();
 }catch(e){el.textContent=e.message}finally{buttons.forEach(b=>b.disabled=false);await loadMaintenanceMode()}
}
function systemDate324(v){return v?new Date(v).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'}):'—'}
async function loadSystem324(){
 const el=document.getElementById('systemDiag324');if(!el||currentAdminRole!=='owner')return;el.textContent='確認中…';
 try{
 const r=await fetch('/api/admin/system324',{headers:auth(),cache:'no-store'});const d=await r.json();if(!r.ok)throw Error(d.error||'診断失敗');
 const x=d.diagnostics;el.textContent=['Version '+d.version,'D1接続：正常','DB容量：'+(x.storage_bytes==null?'取得非対応':Math.round(x.storage_bytes/1024)+' KiB'),...x.checks.map(c=>c.label+'：'+(c.count==null?'確認不可':c.count+'件'))].join('\n');
 document.getElementById('systemHistory324').textContent=d.history.map(h=>systemDate324(h.at)+' '+({start:'開始',update:'設定変更',end:'終了'}[h.action]||h.action)+' / '+h.actor+'\n'+h.reason+' / 予定 '+systemDate324(h.end_at)).join('\n\n')||'履歴なし';
 document.getElementById('systemErrors324').textContent=d.errors.map(h=>systemDate324(h.at)+' '+h.area+' '+h.method+' HTTP '+h.status).join('\n')||'記録なし';
 const b=d.backups;document.getElementById('systemBackups324').textContent=!b.configured?'R2未設定':b.error?b.error:(b.truncated?'一部の一覧です。\n':'')+(b.items.map(h=>systemDate324(h.uploaded)+' / '+h.key+' / '+Math.round(h.size/1024)+' KiB').join('\n')||'保存なし');
 }catch(e){el.textContent='確認失敗：'+e.message}
}
async function cleanupSystem324(){
 if(!confirm('期限切れの認証セッション・一時認証情報だけを整理しますか？'))return;
 try{const r=await fetch('/api/admin/system324',{method:'POST',headers:auth(),body:JSON.stringify({action:'cleanup'})});const d=await r.json();if(!r.ok)throw Error(d.error||'整理失敗');alert(d.deleted+'件を整理しました');await loadSystem324()}catch(e){alert(e.message)}
}
async function openAvailabilityFromMenu(){
 const existing=document.getElementById('availabilityModalCore265');
 if(existing)existing.remove();

 const modal=document.createElement('div');
 modal.id='availabilityModalCore265';
 modal.className='modal open';
 modal.innerHTML=
   '<div class="sheet">'+
     '<button class="btn small" style="float:right" onclick="document.getElementById(\'availabilityModalCore265\')?.remove()">閉じる</button>'+
     '<div class="title">教官の空き時間管理</div>'+
     '<div class="sub" style="margin-top:4px">複数開始時刻または時間帯でまとめて登録できます</div>'+
     '<div id="availabilityCoreBody265"><div class="empty">読み込み中...</div></div>'+
   '</div>';
 document.body.appendChild(modal);

 const body=modal.querySelector('#availabilityCoreBody265');

 try{
   const [insRes,avRes]=await Promise.all([
     fetch('/api/admin/instructors',{headers:auth(),cache:'no-store'}),
     fetch('/api/admin/instructor-availability',{headers:auth(),cache:'no-store'})
   ]);
   const instructors=await insRes.json().catch(()=>[]);
   const availability=await avRes.json().catch(()=>[]);
   if(!insRes.ok)throw new Error('教官一覧を取得できませんでした');
   if(!avRes.ok)throw new Error('空き時間一覧を取得できませんでした（HTTP '+avRes.status+'）');

   const rows=Array.isArray(availability)?availability:(availability.availability||[]);
   const ins=Array.isArray(instructors)?instructors:(instructors.instructors||[]);

   body.innerHTML=
     '<div class="card">'+
       '<div class="field"><label>教官</label><select id="acInstructor265"><option value="">教官を選択...</option>'+
         ins.map(x=>'<option value="'+esc(x.name)+'">'+esc(x.name)+'</option>').join('')+
       '</select></div>'+
       '<div class="field"><label>日付</label><input id="acDate265" type="date"></div>'+
       '<div class="row" style="margin:8px 0">'+
         '<button id="acModeSlots265" class="btn small dark" type="button">開始時刻を複数選ぶ</button>'+
         '<button id="acModeRange265" class="btn small" type="button">時間帯で選ぶ</button>'+
       '</div>'+
       '<div id="acSlotsWrap265">'+
         '<div class="sub">空いている開始時刻を複数タップ</div>'+
         '<div id="acSlotGrid265" style="display:grid;grid-template-columns:repeat(4,1fr);gap:6px;margin-top:7px"></div>'+
         '<div id="acCount265" class="sub" style="margin-top:6px">0件選択中</div>'+
       '</div>'+
       '<div id="acRangeWrap265" style="display:none">'+
         '<div class="formgrid">'+
           '<div class="field"><label>開始</label><select id="acStart265"></select></div>'+
           '<div class="field"><label>終了</label><select id="acEnd265"></select></div>'+
         '</div>'+
         '<div class="sub">例：21:00〜24:00</div>'+
       '</div>'+
       '<div class="field"><label>メモ（任意）</label><input id="acNote265"></div>'+
       '<button id="acSave265" class="btn primary" type="button" style="width:100%">選択した空き時間をまとめて登録</button>'+
       '<div id="acMsg265"></div>'+
       '<div class="card" style="margin-top:12px;background:#fff8f3;border:1px solid #f1c99a">'+
         '<div class="title" style="font-size:14px">休み／対応不可を複数日設定</div>'+ 
         '<div class="sub" style="margin:4px 0 8px">カレンダーから複数の日付をタップして選択できます。選択した日はまとめて登録・解除できます。</div>'+ 
         '<div style="display:grid;grid-template-columns:auto 1fr auto;gap:8px;align-items:center;margin-top:8px">'+
           '<button id="acOffPrev265" class="btn small" type="button">←</button>'+ 
           '<div id="acOffMonth265" style="text-align:center;font-weight:1000"></div>'+ 
           '<button id="acOffNext265" class="btn small" type="button">→</button>'+ 
         '</div>'+ 
         '<div id="acOffCalendar265" style="margin-top:8px"></div>'+ 
         '<div id="acOffSelected265" class="sub" style="margin-top:8px;font-weight:900">0日選択中</div>'+ 
         '<div class="field"><label>共通メモ（任意）</label><input id="acOffNote265" placeholder="例：公休、予定あり"></div>'+ 
         '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">'+
           '<button id="acOffSet265" class="btn small" type="button">選択日をまとめて休みにする</button>'+ 
           '<button id="acOffClear265" class="btn small danger" type="button">選択日の休みをまとめて解除</button>'+ 
         '</div>'+ 
         '<div id="acOffStatus265" class="sub" style="margin-top:7px">教官を選択して、日付をタップしてください。</div>'+ 
       '</div>'+     '<div class="section">登録済みの休み／対応不可</div>'+
     '<div id="acOffList265"></div>'+
     '<div class="section">登録済みの空き時間</div>'+
     '<div class="sub" style="margin:-4px 0 8px">教官ごとにまとめて表示します。日付をまたぐ連続枠は「翌」を付けて1本にまとめます。</div>'+
     '<div id="acList265"></div>';

   let mode='slots';
   let selected=new Set();
   let selectedOffDates=new Set();
   let offRowsCache=[];
   const nowJst=new Date(Date.now()+9*60*60*1000);
   let offMonthCursor=new Date(nowJst.getUTCFullYear(),nowJst.getUTCMonth(),1);

   const offYmd=(y,m,d)=>String(y)+'-'+String(m+1).padStart(2,'0')+'-'+String(d).padStart(2,'0');
   const renderOffCalendar=()=>{
     const box=body.querySelector('#acOffCalendar265');
     const label=body.querySelector('#acOffMonth265');
     const count=body.querySelector('#acOffSelected265');
     if(!box||!label||!count)return;
     const y=offMonthCursor.getFullYear(),m=offMonthCursor.getMonth();
     label.textContent=y+'年 '+(m+1)+'月';
     const first=new Date(y,m,1), last=new Date(y,m+1,0), start=first.getDay();
     const instructor=String(body.querySelector('#acInstructor265')?.value||'').trim();
     const registered=new Set(offRowsCache.filter(x=>String(x.instructor_name||'')===instructor && String(x.status||'')==='off').map(x=>String(x.target_date||'')));
     let html='<div style="display:grid;grid-template-columns:repeat(7,1fr);gap:5px">';
     ['日','月','火','水','木','金','土'].forEach(w=>html+='<div style="text-align:center;font-size:10px;font-weight:900;color:#64748b;padding:3px 0">'+w+'</div>');
     for(let i=0;i<start;i++)html+='<div></div>';
     for(let d=1;d<=last.getDate();d++){
       const ymd=offYmd(y,m,d), sel=selectedOffDates.has(ymd), reg=registered.has(ymd);
       html+='<button type="button" class="acOffDate265" data-date="'+ymd+'" style="min-height:48px;border-radius:10px;border:1px solid '+(sel?'#1659a7':reg?'#e3b95a':'#d7dee8')+';background:'+(sel?'#1659a7':reg?'#fff8dc':'#fff')+';color:'+(sel?'#fff':'#0b1726')+';font-weight:1000;font-size:12px;padding:4px">'+d+(reg?'<div style="font-size:8px;margin-top:2px">登録済</div>':'')+'</button>';
     }
     html+='</div>';
     box.innerHTML=html;
     count.textContent=selectedOffDates.size+'日選択中'+(selectedOffDates.size?'：'+[...selectedOffDates].sort().join(' / '):'');
     box.querySelectorAll('.acOffDate265').forEach(btn=>btn.onclick=()=>{
       const date=String(btn.dataset.date||'');
       if(selectedOffDates.has(date))selectedOffDates.delete(date);else selectedOffDates.add(date);
       renderOffCalendar();
     });
   };
   body.querySelector('#acOffPrev265').onclick=()=>{offMonthCursor=new Date(offMonthCursor.getFullYear(),offMonthCursor.getMonth()-1,1);renderOffCalendar()};
   body.querySelector('#acOffNext265').onclick=()=>{offMonthCursor=new Date(offMonthCursor.getFullYear(),offMonthCursor.getMonth()+1,1);renderOffCalendar()};

   const setMode=(m)=>{
     mode=m;
     body.querySelector('#acSlotsWrap265').style.display=m==='slots'?'block':'none';
     body.querySelector('#acRangeWrap265').style.display=m==='range'?'block':'none';
     body.querySelector('#acModeSlots265').className='btn small '+(m==='slots'?'dark':'');
     body.querySelector('#acModeRange265').className='btn small '+(m==='range'?'dark':'');
     body.querySelector('#acSave265').textContent=m==='slots'?'選択した空き時間をまとめて登録':'時間帯を登録';
   };

   body.querySelector('#acModeSlots265').onclick=()=>setMode('slots');
   body.querySelector('#acModeRange265').onclick=()=>setMode('range');

   const slotGrid=body.querySelector('#acSlotGrid265');
   const slotTimes=[];
   for(let h=0;h<24;h++)for(const m of [0,30])slotTimes.push(String(h).padStart(2,'0')+':'+String(m).padStart(2,'0'));
   slotGrid.innerHTML=slotTimes.map(t=>
     '<button type="button" class="btn small acSlotBtn265" data-time="'+t+'">'+t+'〜</button>'
   ).join('');

   const refreshCount=()=>{
     body.querySelector('#acCount265').textContent=selected.size+'件選択中'+(selected.size?'：'+[...selected].sort().join(' / '):'');
   };

   slotGrid.querySelectorAll('.acSlotBtn265').forEach(btn=>{
     btn.onclick=()=>{
       const t=btn.dataset.time;
       if(selected.has(t)){selected.delete(t);btn.classList.remove('dark')}
       else{selected.add(t);btn.classList.add('dark')}
       refreshCount();
     };
   });

   const quarter=[];
   for(let h=0;h<24;h++)for(const m of [0,15,30,45]){
     const t=String(h).padStart(2,'0')+':'+String(m).padStart(2,'0');
     quarter.push('<option value="'+t+'">'+t+'</option>');
   }
   body.querySelector('#acStart265').innerHTML='<option value="">開始</option>'+quarter.join('');
   body.querySelector('#acEnd265').innerHTML='<option value="">終了</option>'+quarter.join('')+'<option value="24:00">24:00</option>';

   const renderList=(data)=>{
     const box=body.querySelector('#acList265');
     if(!Array.isArray(data)||!data.length){
       box.innerHTML='<div class="empty">登録済みの空き時間はありません。</div>';return;
     }

     const groups=new Map();
     data.forEach(x=>{
       const instructor=String(x.instructor_name||'').trim();
       const date=String(x.available_date||'').trim();
       if(!instructor||!date)return;
       if(!groups.has(instructor))groups.set(instructor,new Map());
       const byDate=groups.get(instructor);
       if(!byDate.has(date))byDate.set(date,[]);
       byDate.get(date).push(x);
     });

     const cards=[];
     for(const [instructor,byDate] of groups){
       const days=[];
       for(const [date,items] of byDate){
         items.sort((a,b)=>String(b.start_time||'').localeCompare(String(a.start_time||'')));

         // 夜〜深夜をまたぐ連続枠は「22:30〜翌02:30」のように1本へまとめる。
         const late=items.find(x=>String(x.end_time||'')==='24:00' && String(x.start_time||'')>='18:00');
         const early=items.find(x=>String(x.start_time||'')==='00:00' && String(x.end_time||'')<='06:00');

         const displayItems=[];
         const consumed=new Set();

         if(late && early){
           displayItems.push({
             ids:[Number(late.id||0),Number(early.id||0)].filter(Boolean),
             label:String(late.start_time||'')+'〜翌'+String(early.end_time||''),
             overnight:true
           });
           consumed.add(Number(late.id||0));
           consumed.add(Number(early.id||0));
         }

         for(const x of items){
           const id=Number(x.id||0);
           if(consumed.has(id))continue;
           displayItems.push({
             ids:[id].filter(Boolean),
             label:String(x.start_time||'')+'〜'+String(x.end_time||''),
             overnight:false
           });
         }

         const chips=displayItems.map((x,i)=>
           '<span style="display:inline-flex;align-items:center;gap:7px;padding:7px 10px;border:1px solid #dbe4ee;border-radius:999px;background:#f8fafc;font-size:12px;font-weight:700">'+
             '<span>'+esc(x.label)+'</span>'+
             (x.overnight?'<span style="font-size:10px;color:#64748b;font-weight:800">日付またぎ</span>':'')+
             '<button type="button" class="acDel274" data-ids="'+esc(x.ids.join(','))+'" aria-label="この時間帯を削除" style="border:1px solid #f3c7c3;background:#fff7f6;color:#b42318;font-weight:800;font-size:11px;padding:4px 7px;border-radius:999px;line-height:1.2">削除</button>'+
           '</span>'
         ).join('');

         days.push(
           '<div style="padding:10px 0;border-top:1px solid #edf1f5">'+
             '<div style="font-size:13px;font-weight:900;margin-bottom:7px">'+esc(date)+'</div>'+
             '<div style="display:flex;gap:7px;flex-wrap:wrap">'+chips+'</div>'+
           '</div>'
         );
       }

       cards.push(
         '<div class="card" style="padding:14px;margin-bottom:10px">'+
           '<div class="between" style="align-items:center">'+
             '<div style="font-size:18px;font-weight:900">'+esc(instructor)+'</div>'+
             '<span class="pill">'+byDate.size+'日分</span>'+
           '</div>'+
           days.join('')+
         '</div>'
       );
     }

     box.innerHTML=cards.join('');

     box.querySelectorAll('.acDel274').forEach(b=>{
       b.onclick=async()=>{
         const ids=String(b.dataset.ids||'').split(',').map(Number).filter(Boolean);
         if(!ids.length)return;
         if(!confirm(ids.length>1?'この日付またぎの空き時間をまとめて削除しますか？':'この空き時間を削除しますか？'))return;

         for(const id of ids){
           const r=await fetch('/api/admin/instructor-availability/'+id,{
             method:'DELETE',
             headers:auth()
           });
           const d=await r.json().catch(()=>({}));
           if(!r.ok)return alert(d.error||'削除に失敗しました');
         }
         openAvailabilityFromMenu();
       };
     });
   };
   renderList(rows);

   const renderOffList=async()=>{
     const list=body.querySelector('#acOffList265');
     if(!list)return;
     list.innerHTML='<div class="sub">読み込み中...</div>';
     try{
       const r=await fetch('/api/admin/instructor-day-status',{headers:auth(),cache:'no-store'});
       const d=await r.json().catch(()=>({}));
       if(!r.ok)throw new Error(d.error||'取得に失敗しました');
       const rows=(d.rows||[]).filter(x=>String(x.status||'')==='off');
       offRowsCache=rows;
       renderOffCalendar();
       if(!rows.length){
         list.innerHTML='<div class="empty">登録済みの休み／対応不可はありません。</div>';
         return;
       }
       list.innerHTML=rows.map((x,i)=>
         '<div class="card" style="padding:10px"><div class="between">'+
           '<div><b>'+esc(x.instructor_name||'')+'</b>'+
             '<div class="sub">'+esc(x.target_date||'')+'　休み／対応不可</div>'+
             (x.note?'<div class="sub">'+esc(x.note)+'</div>':'')+
           '</div>'+
           '<button type="button" class="btn small danger acOffDel265" data-index="'+i+'">解除</button>'+
         '</div></div>'
       ).join('');

       list.querySelectorAll('.acOffDel265').forEach(btn=>{
         btn.onclick=async()=>{
           const row=rows[Number(btn.dataset.index)];
           if(!row)return;
           if(!confirm(row.instructor_name+' の '+row.target_date+' の休み／対応不可を解除しますか？'))return;
           const rr=await fetch(
             '/api/admin/instructor-day-status?instructor='+encodeURIComponent(row.instructor_name)+'&date='+encodeURIComponent(row.target_date),
             {method:'DELETE',headers:auth()}
           );
           const dd=await rr.json().catch(()=>({}));
           if(!rr.ok)return alert(dd.error||'解除に失敗しました');
           renderOffCalendar();
   await renderOffList();
           await refreshOffStatus();
         };
       });
     }catch(e){
       list.innerHTML='<div class="notice error">'+esc(String(e?.message||e))+'</div>';
     }
   };

   const refreshOffStatus=async()=>{
     const instructor=String(body.querySelector('#acInstructor265')?.value||'').trim();
     const statusBox=body.querySelector('#acOffStatus265');
     if(!statusBox)return;
     if(!instructor){
       statusBox.textContent='教官を選択して、日付をタップしてください。';
       renderOffCalendar();
       return;
     }
     statusBox.textContent=selectedOffDates.size
       ? '選択中：'+selectedOffDates.size+'日'
       : '日付をタップして複数選択できます。';
     renderOffCalendar();
   };

   body.querySelector('#acInstructor265').addEventListener('change',refreshOffStatus);

   body.querySelector('#acOffSet265').onclick=async()=>{
     const instructor=String(body.querySelector('#acInstructor265').value||'').trim();
     const dates=[...selectedOffDates].sort();
     const note=String(body.querySelector('#acOffNote265').value||'').trim();
     if(!instructor)return alert('教官を選択してください');
     if(!dates.length)return alert('休みにする日付を1日以上選択してください');
     if(!confirm(instructor+' の '+dates.length+'日分を「休み／対応不可」にしますか？'))return;

     const r=await fetch('/api/admin/instructor-day-status',{
       method:'POST',headers:auth(),body:JSON.stringify({instructor,dates,note})
     });
     const d=await r.json().catch(()=>({}));
     if(!r.ok)return alert(d.error||'休み設定を登録できませんでした');
     selectedOffDates.clear();
     await renderOffList();
     await refreshOffStatus();
     alert(d.count+'日分を休み／対応不可として登録しました');
   };

   body.querySelector('#acOffClear265').onclick=async()=>{
     const instructor=String(body.querySelector('#acInstructor265').value||'').trim();
     const dates=[...selectedOffDates].sort();
     if(!instructor)return alert('教官を選択してください');
     if(!dates.length)return alert('解除する日付を1日以上選択してください');
     if(!confirm(instructor+' の '+dates.length+'日分の休み設定を解除しますか？'))return;

     const r=await fetch('/api/admin/instructor-day-status/bulk-delete',{
       method:'POST',headers:auth(),body:JSON.stringify({instructor,dates})
     });
     const d=await r.json().catch(()=>({}));
     if(!r.ok)return alert(d.error||'休み設定を解除できませんでした');
     selectedOffDates.clear();
     await renderOffList();
     await refreshOffStatus();
     alert(d.count+'日分の休み設定を解除しました');
   };

   await renderOffList();

   body.querySelector('#acSave265').onclick=async()=>{
     const instructor=String(body.querySelector('#acInstructor265').value||'').trim();
     const date=String(body.querySelector('#acDate265').value||'').trim();
     if(!instructor)return alert('教官を選択してください');
     if(!date)return alert('日付を選択してください');

     const payload={instructor,start_date:date,end_date:date,weekdays:[new Date(date+'T00:00:00Z').getUTCDay()],mode};

     if(mode==='slots'){
       if(!selected.size)return alert('開始時刻を1つ以上選択してください');
       payload.slots=[...selected];
     }else{
       const st=body.querySelector('#acStart265').value;
       const et=body.querySelector('#acEnd265').value;
       if(!st||!et)return alert('開始時刻と終了時刻を選択してください');
       if(st>=et)return alert('終了時刻は開始時刻より後にしてください');
       payload.start_time=st;
       payload.end_time=et;
     }

     const r=await fetch('/api/admin/instructor-availability/bulk',{method:'POST',headers:auth(),body:JSON.stringify(payload)});
     const d=await r.json().catch(()=>({}));
     if(!r.ok)return alert(d.error||'登録できませんでした');
     alert(Number(d.inserted||0)+'件登録しました');
     openAvailabilityFromMenu();
   };

   refreshCount();
 }catch(e){
   body.innerHTML='<div class="notice error">'+esc(e?.message||'空き時間管理を読み込めませんでした')+'</div>';
 }
}function closeManageMenu(){document.getElementById('manageModal')?.classList.remove('open')}
let adminReservationFilter='all';
let traineeDashboardFilter='all';
let dashboardToday='';
let dashboardWeekEnd='';

const reservationFilterLabels={
  all:'すべての対応中予約',
  today:'今日の研修予定',
  week:'今週の研修予定',
  needsAction:'対応が必要な予約（承認待ち・再受講・処理待ち）',
  pending:'承認待ち',
  unassigned:'担当教官未決定',
  expired:'希望日時超過',
  retake:'再受講',
  overdue:'処理待ち（予定時刻超過）'
};
const traineeFilterLabels={
  all:'すべての研修生',
  inProgress:'研修中・未修了',
  completed:'全研修修了',
  retake:'再受講あり',
  orientationPending:'オリエンテーション未'
};

async function refreshAdminNow(){
 await loadAdmin();
 if(document.getElementById('reservationsSection')?.style.display!=='none')await loadReservationControl();
}

async function openDashboardReservations(filter){
 adminReservationFilter=filter||'all';
 showAdminSection('reservations');
 await loadReservationControl();

 if(adminReservationFilter==='expired'||adminReservationFilter==='retake'){
   document.getElementById('trainingHistoryFold').open=true;
   const section=adminReservationFilter==='retake'?document.getElementById('retakeHistoryBox'):document.getElementById('expiredAdminList').closest('details');
   if(section)section.open=true;
 }
 const targetId=adminReservationFilter==='expired'
   ?'expiredAdminList'
   :adminReservationFilter==='retake'
     ?'retakeHistoryBox'
     :'reservationsSection';

 setTimeout(()=>{
   const target=document.getElementById(targetId);
   if(target){
     target.scrollIntoView({behavior:'smooth',block:'start'});
     setTimeout(()=>window.scrollBy({top:-16,behavior:'smooth'}),280);
   }
 },120);
}
function clearDashboardReservationFilter(){
 adminReservationFilter='all';
 loadReservationControl();
}
async function openDashboardTrainees(filter){
 traineeDashboardFilter=filter||'all';
 showAdminSection('trainees');
 await loadTrainees();
 setTimeout(()=>{
   const target=document.getElementById('traineeSection');
   if(target){
     target.scrollIntoView({behavior:'smooth',block:'start'});
     setTimeout(()=>window.scrollBy({top:-16,behavior:'smooth'}),280);
   }
 },120);
}
function clearDashboardTraineeFilter(){
 traineeDashboardFilter='all';
 renderTrainees();
}
function updateReservationFilterBar(){
 const bar=document.getElementById('reservationDashboardFilterBar');
 const label=document.getElementById('reservationDashboardFilterLabel');
 if(!bar||!label)return;
 if(adminReservationFilter==='all'){bar.style.display='none';return}
 bar.style.display='flex';
 label.textContent='表示中：'+(reservationFilterLabels[adminReservationFilter]||'絞り込み');
}
function updateTraineeFilterBar(){
 const bar=document.getElementById('traineeDashboardFilterBar');
 const label=document.getElementById('traineeDashboardFilterLabel');
 if(!bar||!label)return;
 if(traineeDashboardFilter==='all'){bar.style.display='none';return}
 bar.style.display='flex';
 label.textContent='表示中：'+(traineeFilterLabels[traineeDashboardFilter]||'絞り込み');
}

let exam321Data={rows:[],audit:[]};
async function loadExam321(){try{const r=await fetch('/api/admin/exam321',{headers:auth()});if(!r.ok)throw Error('取得失敗');exam321Data=await r.json();renderExam321();}catch(e){document.getElementById('exam321Rows').textContent=e.message;}}
function exam321Date(x){return x?new Date(x).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo',hour12:false}):'記録なし';}
function filteredExam321(){const q=document.getElementById('exam321Search').value.toLowerCase(),f=document.getElementById('exam321Filter').value;return exam321Data.rows.filter(x=>(!f||x.exam_result===f)&&[x.player_name,x.assigned_instructor,x.actor,exam321Date(x.passed_at)].join(' ').toLowerCase().includes(q));}
function renderExam321(){const rows=filteredExam321(),pass=rows.filter(x=>x.exam_result==='pass').length,scores=rows.filter(x=>x.exam_score!=null);document.getElementById('exam321Rows').innerHTML='<p>判定件数 '+rows.length+' ／ 合格 '+pass+' ／ 合格率 '+(rows.length?Math.round(pass/rows.length*100):0)+'% ／ 平均点 '+(scores.length?(scores.reduce((a,x)=>a+Number(x.exam_score),0)/scores.length).toFixed(1):'—')+'</p>'+rows.map(x=>'<div class="card"><b>'+esc(x.player_name)+' ／ '+(x.exam_result==='pass'?'合格':'不合格')+'</b><p>点数：'+esc(x.exam_score??'未入力')+'<br>担当：'+esc(x.assigned_instructor||'未設定')+'<br>合格処理者：'+esc(x.actor||'記録なし')+'<br>合格処理日時：'+esc(exam321Date(x.passed_at))+'<br>通知：'+(x.sent_at?'送信記録あり':'送信記録なし')+'</p>'+(x.exam_result==='pass'&&!x.sent_at?'<button class="btn" onclick="retryExamPassNotification('+Number(x.id)+')">通知再送</button>':'')+'</div>').join('');document.getElementById('exam321Audit').innerHTML=exam321Data.audit.map(x=>'<p>'+esc(exam321Date(x.at))+' ／ '+esc(x.actor)+' ／ '+esc(x.player)+'<br>'+esc(x.old_result||'未判定')+' → '+esc(x.new_result||'未判定')+' ／ '+esc(x.old_score??'—')+' → '+esc(x.new_score??'—')+'<br>理由：'+esc(x.reason||'なし')+'</p>').join('');}
function csvExam321(){const cell=v=>{let x=String(v??'');if(/^[=+@-]/.test(x.trim()))x="'"+x;return '"'+x.replace(/"/g,'""')+'"';};const rows=[['予約ID','研修生','判定','点数','担当','合格処理者','合格処理日時','通知'],...filteredExam321().map(x=>[x.id,x.player_name,x.exam_result,x.exam_score,x.assigned_instructor,x.actor||'記録なし',exam321Date(x.passed_at),x.sent_at?'送信記録あり':'送信記録なし'])];const url=URL.createObjectURL(new Blob(['\uFEFF'+rows.map(r=>r.map(cell).join(',')).join('\\r\\n')],{type:'text/csv;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download='exam-results.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function showAdminSection(section){
 document.getElementById('exam321Section').style.display=section==='exam321'?'block':'none';document.getElementById('tabExam321').className='btn '+(section==='exam321'?'dark':'');if(section==='exam321')loadExam321();
 const programs=section==='programs';
 const instructors=section==='instructors';
 const trainees=section==='trainees';
 const records=section==='records';
 const calendar=section==='calendar';
 const reservations=section==='reservations';
 const surveys=section==='surveys';
 const graduates=section==='graduates';
 document.getElementById('graduatesSection').style.display=graduates?'block':'none';
 document.getElementById('tabGraduates').className='btn '+(graduates?'dark':'');
 if(graduates)loadGraduates();
 document.getElementById('programSection').style.display=programs?'block':'none';
 document.getElementById('instructorSection').style.display=instructors?'block':'none';
 document.getElementById('traineeSection').style.display=trainees?'block':'none';
 document.getElementById('recordsSection').style.display=records?'block':'none';
 document.getElementById('calendarSection').style.display=calendar?'block':'none';
 document.getElementById('reservationsSection').style.display=reservations?'block':'none';
 document.getElementById('surveySectionAdmin').style.display=surveys?'block':'none';
 document.getElementById('tabPrograms').className='btn '+(programs?'dark':'');
 document.getElementById('tabInstructors').className='btn '+(instructors?'dark':'');
 document.getElementById('tabTrainees').className='btn '+(trainees?'dark':'');
 document.getElementById('tabRecords').className='btn '+(records?'dark':'');
 document.getElementById('tabCalendar').className='btn '+(calendar?'dark':'');
 document.getElementById('tabReservations').className='btn '+(reservations?'dark':'');
 document.getElementById('tabSurveys').className='btn '+(surveys?'dark':'');
 if(programs)loadPrograms();
 if(instructors)loadInstructors();
 if(trainees)loadTrainees();
 if(records)loadTraineeRecords();
 if(calendar)loadInstructorCalendar();
 if(reservations)loadReservationControl();
 if(surveys){loadAdminSurveys();loadSurveyAnalysis322();}
}
let auditBefore317=0;
async function loadStats318(){const el=document.getElementById('stats318');try{const q=new URLSearchParams({start:document.getElementById('statsStart318').value,end:document.getElementById('statsEnd318').value});const r=await fetch('/api/admin/stats318?'+q,{headers:auth()});if(!r.ok)throw Error('取得失敗');const d=await r.json();el.innerHTML=d.rows.map(x=>'<div class="card"><b>'+esc(x.title)+'</b><div>受講 '+Number(x.attempts)+'件 / 修了 '+Number(x.passed||0)+'件 / 合格率 '+(x.attempts?(100*x.passed/x.attempts).toFixed(1)+'%':'—')+' / 平均受講回数 '+(x.people?(x.attempts/x.people).toFixed(2):'—')+'</div></div>').join('');}catch(e){el.textContent='取得できませんでした';}}
async function backupNow318(){const el=document.getElementById('backup318');try{const r=await fetch('/api/admin/backup318',{method:'POST',headers:auth()});const d=await r.json();el.textContent=r.ok?'保存済み：'+d.key:(d.error||'保存失敗');}catch(e){el.textContent='保存失敗';}}
async function loadAudit317(before){const el=document.getElementById('audit317');el.textContent='取得中…';try{const r=await fetch('/api/admin/audit317?before='+Number(before||0),{headers:auth(),cache:'no-store'});if(!r.ok)throw Error('取得失敗');const d=await r.json();const rows=d.rows||[];auditBefore317=rows.length?rows[rows.length-1].id:0;el.innerHTML=rows.map(x=>'<div class="card"><b>'+esc(x.actor)+'</b><div class="sub">'+esc(new Date(x.at).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'}))+'</div><div style="overflow-wrap:anywhere">'+esc(x.method+' '+x.path)+' / HTTP '+Number(x.http_status)+'</div></div>').join('')||'記録なし';}catch(e){el.textContent='取得できませんでした';}}
let graduateData=null;
async function loadGraduates(){
 graduateData=null;document.getElementById('gradStats').textContent='集計中...';document.getElementById('gradMonths').textContent='';document.getElementById('gradList').textContent='';
 try{const r=await fetch('/api/admin/graduates',{headers:auth(),cache:'no-store'});if(!r.ok)throw Error('取得失敗');graduateData=await r.json();renderGraduates()}catch(e){document.getElementById('gradStats').textContent='修了者一覧を取得できませんでした。更新してください。'}
}
function graduateRows(){if(!graduateData)return [];const f=document.getElementById('gradFrom').value,t=document.getElementById('gradTo').value,q=document.getElementById('gradSearch').value.trim().toLowerCase(),sort=document.getElementById('gradSort').value;return graduateData.rows.filter(x=>(!f||x.end>=f)&&(!t||x.end&&x.end<=t)&&(!q||x.name.toLowerCase().includes(q))).sort((a,b)=>sort==='short'?(a.days??Infinity)-(b.days??Infinity):sort==='long'?(b.days??-1)-(a.days??-1):b.end.localeCompare(a.end))}
function renderGraduates(){if(!graduateData)return;const rows=graduateRows(),days=rows.map(x=>x.days).filter(Number.isFinite),avg=a=>a.length?(a.reduce((x,y)=>x+y,0)/a.length).toFixed(1):'—';const metrics=[['修了者',rows.length+'名'],['平均修了日数',avg(days)+'日'],['最短',days.length?Math.min(...days)+'日':'—'],['最長',days.length?Math.max(...days)+'日':'—']];document.getElementById('gradStats').innerHTML='<div class="card"><div class="grid2">'+metrics.map(x=>'<div style="padding:8px;border:1px solid #d5dfeb;border-radius:10px"><div class="sub">'+x[0]+'</div><b style="font-size:20px">'+x[1]+'</b></div>').join('')+'</div><div class="sub">日数集計（参考値含む） '+days.length+'名／日付不足等 '+(rows.length-days.length)+'名<br>全登録者に対する現在の修了率：'+(graduateData.total? (graduateData.rows.length/graduateData.total*100).toFixed(1)+'%':'—')+'（期間・検索条件に依存しません）</div></div>';const months={};for(const x of rows){if(!x.end)continue;const m=x.end.slice(0,7);(months[m]??=[]).push(x)}const max=Math.max(1,...days);document.getElementById('gradMonths').innerHTML='<div class="card"><b>月別修了者数・平均日数</b>'+Object.keys(months).sort().map(m=>{const a=months[m].map(x=>x.days).filter(Number.isFinite),v=avg(a);return '<div style="margin-top:10px">'+esc(m)+'　'+months[m].length+'名 ／ '+v+'日<div style="height:7px;background:#e4e9f0;border-radius:4px"><div style="height:7px;background:#315a82;border-radius:4px;width:'+(a.length?Number(v)/max*100:0)+'%"></div></div></div>'}).join('')+'</div>';document.getElementById('gradList').innerHTML='<div class="card"><b>全研修修了者一覧</b>'+ (rows.length?rows.map(x=>'<div style="padding:10px 0;border-bottom:1px solid #e4e9f0"><div class="between"><b>'+esc(x.name)+'</b><b>'+ (x.days===null?'—':x.days+'日')+'</b></div><div class="sub">登録 '+esc(x.start||'不明')+' → 修了 '+esc(x.end||'不明')+'<br>'+esc(x.reason||x.source||'')+'</div></div>').join(''):'<div class="empty">該当者はいません</div>')+'</div>'}
function exportGraduates(){if(!graduateData)return;const cell=v=>{let t=String(v??'');if(/^[=+@\-\t\r]/.test(t))t="'"+t;return '"'+t.replaceAll('"','""')+'"'};const csv=[['研修生名','集計開始日','修了日','日数','開始日の根拠・集計不可理由'],...graduateRows().map(x=>[x.name,x.start,x.end,x.days,x.reason||x.source])].map(r=>r.map(cell).join(',')).join(String.fromCharCode(13,10));const url=URL.createObjectURL(new Blob([String.fromCharCode(65279),csv],{type:'text/csv;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download='training-graduates.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
function reservationPreferenceDateTime(x,pref){
 const map={
   1:[x?.preferred_date,x?.preferred_time],
   2:[x?.preferred_date2,x?.preferred_time2],
   3:[x?.preferred_date3,x?.preferred_time3]
 };
 const pair=map[Number(pref)]||['',''];
 return [String(pair[0]||'').trim(),String(pair[1]||'').trim()];
}
function isFuturePreference(x,pref){
 const [d,t]=reservationPreferenceDateTime(x,pref);
 if(!d||!t)return false;
 const ms=Date.parse(d+'T'+t.slice(0,5)+':00+09:00');
 return Number.isFinite(ms) && ms>Date.now();
}
function futureAlternativePreferences(x){
 const current=Number(x?.confirmed_preference||0);
 return [1,2,3].filter(p=>p!==current && isFuturePreference(x,p));
}

function isPastConfirmedReservation(x){
 const d=String(x?.confirmed_date||'').trim();
 const t=String(x?.confirmed_time||'').trim();
 if(!d||!t)return false;
 const ms=Date.parse(d+'T'+t.slice(0,5)+':00+09:00');
 return Number.isFinite(ms) && ms<Date.now();
}

function renderCompactHistory(items,renderItem,emptyText,idPrefix){
 const rows=Array.isArray(items)?items:[];
 if(!rows.length)return '<div class="empty">'+esc(emptyText)+'</div>';
 const first=rows.slice(0,2).map(renderItem).join('');
 const rest=rows.slice(2).map(renderItem).join('');
 if(!rest)return first;
 const moreId=idPrefix+'_more';
 return first+
   '<div id="'+moreId+'" style="display:none">'+rest+'</div>'+
   '<button class="btn small" style="width:100%;margin-top:8px" type="button" onclick="toggleCompactHistory(\''+moreId+'\',this)">もっと見る（残り'+(rows.length-2)+'件）</button>';
}
function toggleCompactHistory(id,btn){
 const el=document.getElementById(id);
 if(!el)return;
 const open=el.style.display!=='none';
 el.style.display=open?'none':'';
 if(btn)btn.textContent=open?'もっと見る':'閉じる';
}

function formatTrainingStartedAt(value){
 const s=String(value||'').trim();
 if(!s)return '開始済み';
 const d=new Date(s);
 if(!Number.isFinite(d.getTime()))return s;
 const j=new Date(d.getTime()+9*60*60*1000);
 return j.getUTCFullYear()+'-'+String(j.getUTCMonth()+1).padStart(2,'0')+'-'+String(j.getUTCDate()).padStart(2,'0')+' '+String(j.getUTCHours()).padStart(2,'0')+':'+String(j.getUTCMinutes()).padStart(2,'0');
}

async function loadReservationControl(){
 const e=document.getElementById('reservationControlList');
 const completedEl=document.getElementById('completedAdminList');
 const completedCount=document.getElementById('completedAdminCount');
 const retakeEl=document.getElementById('retakeAdminList');
 const retakeCount=document.getElementById('retakeAdminCount');
 const expiredEl=document.getElementById('expiredAdminList');
 const expiredCount=document.getElementById('expiredAdminCount');
 const rankingEl=document.getElementById('instructorRankingList');
 if(!e)return;
 e.innerHTML='<div class="empty">予約一覧を読み込んでいます...</div>';
 try{

 if(!instructorRows.length){
   try{
     const ir=await fetch('/api/admin/instructors',{headers:auth(),cache:'no-store'});
     const id=await ir.json().catch(()=>[]);
     if(ir.ok && Array.isArray(id))instructorRows=id;
   }catch(_){}
 }

 const r=await fetch('/api/admin/reservation-control',{headers:auth()});
 const d=await r.json().catch(()=>[]);
 if(!r.ok){
   e.innerHTML='<div class="notice error">'+esc(d.error||'予約一覧を取得できませんでした')+'</div>';
   return;
 }
 const all=Array.isArray(d)?d:[];
 const completed=all.filter(x=>x.status==='completed');
 let fullCompletedKeys221=new Set();
 try{
   const tr=await fetch('/api/admin/trainees',{headers:auth(),cache:'no-store'});
   const td=await tr.json().catch(()=>[]);
   if(tr.ok && Array.isArray(td)){
     for(const p of td){
       if(!p?.all_completed)continue;
       for(const v of [p.discord_id,p.login_name,p.player_name]){
         const k=String(v||'').trim().toLowerCase();
         if(k)fullCompletedKeys221.add(k);
       }
     }
   }
 }catch(_){}
 const rowIsFullyCompleted221=(x)=>{
   const keys=[
     String(x?.discord_id||'').trim().toLowerCase(),
     String(x?.player_name||'').trim().toLowerCase()
   ].filter(Boolean);
   return keys.some(k=>fullCompletedKeys221.has(k));
 };
 const sameReservationPerson=(a,b)=>{
   const ad=String(a?.discord_id||'').trim().toLowerCase();
   const bd=String(b?.discord_id||'').trim().toLowerCase();
   const an=String(a?.player_name||'').trim().toLowerCase();
   const bn=String(b?.player_name||'').trim().toLowerCase();
   return (!!ad && !!bd && ad===bd) || (!!an && !!bn && an===bn);
 };
 const sameReservationTraining=(a,b)=>{
   const aid=Number(a?.training_id||0),bid=Number(b?.training_id||0);
   const at=String(a?.title||'').trim().toLowerCase();
   const bt=String(b?.title||'').trim().toLowerCase();
   return (!!aid && !!bid && aid===bid) || (!!at && !!bt && at===bt);
 };
 const retakeHistory=all.filter(x=>{
   if(x.status!=='retake')return false;
   if(rowIsFullyCompleted221(x))return false;
   const retakeId=Number(x.id||0);
   return !all.some(y=>
     y.status==='completed' &&
     Number(y.id||0)>retakeId &&
     sameReservationPerson(x,y) &&
     sameReservationTraining(x,y)
   );
 });
 const expiredHistory=all.filter(x=>x.status==='expired');
 // 処理済みの再受講は操作対象から外し、履歴として扱う。
 const active=all.filter(x=>!['completed','retake','expired'].includes(String(x.status||'')));

 let displayActive=active;
 if(adminReservationFilter==='today'){
   displayActive=active.filter(x=>x.status==='reserved' && String(x.confirmed_date||'')===dashboardToday);
 }else if(adminReservationFilter==='week'){
   displayActive=active.filter(x=>x.status==='reserved' && String(x.confirmed_date||'')>=dashboardToday && String(x.confirmed_date||'')<=dashboardWeekEnd);
 }else if(adminReservationFilter==='needsAction'){
   displayActive=active.filter(x=>x.status==='pending' || (x.status==='reserved' && !String(x.training_started_at||'').trim() && isPastConfirmedReservation(x)));
 }else if(adminReservationFilter==='pending'){
   displayActive=active.filter(x=>x.status==='pending');
 }else if(adminReservationFilter==='unassigned'){
   displayActive=active.filter(x=>x.status==='pending' && !String(x.assigned_instructor||'').trim());
 }else if(adminReservationFilter==='retake'){
   displayActive=[];
 }else if(adminReservationFilter==='overdue'){
   displayActive=active.filter(x=>x.status==='reserved' && !String(x.training_started_at||'').trim() && isPastConfirmedReservation(x));
 }else if(adminReservationFilter==='expired'){
   displayActive=[];
 }
 updateReservationFilterBar();

 if(completedCount)completedCount.textContent=String(completed.length);
 if(retakeCount)retakeCount.textContent=String(retakeHistory.length);
 if(expiredCount)expiredCount.textContent=String(expiredHistory.length);

 if(completedEl){
   completedEl.innerHTML=renderCompactHistory(completed,(x)=>{
     const confirmed=[x.confirmed_date||'',x.confirmed_time||''].filter(Boolean).join(' ');
     const isRecognition=String(x.note||'')==='途中参加による既修了認定' || String(x.assigned_instructor||'')==='既修了認定';
     const isOrientation=isOrientationHistoryName(x.title||'');
     const undoLabel=isRecognition?'既修了認定を取り消す':isOrientation?'オリエンテーションを未に戻す':'受講済みを取り消す';
     const undoKind=isRecognition?'recognition':isOrientation?'orientation':'completed';
     return '<div class="completedHistoryRow"><div class="name">'+esc(x.title||'研修')+'</div>'+
       '<div class="meta">研修生：'+esc(x.player_name||'')+
       (x.assigned_instructor?' ／ 担当教官：'+esc(x.assigned_instructor):'')+
       (confirmed?' ／ '+esc(confirmed):'')+
       (x.exam_result?(' ／ 判定：'+(x.exam_result==='pass'?'合格':'不合格')):(isPatrolPracticalExamName(x.title||'')&&x.status==='completed'?' ／ 判定：合格':''))+
       ((x.exam_score===null||x.exam_score===undefined)?'':' ／ 得点：'+esc(String(x.exam_score))+'点')+
       '</div>'+
       (isFinalEmploymentExamName(x.title)&&x.exam_result==='pass'?'<button type="button" class="btn small" onclick="retryExamPassNotification('+Number(x.id)+')">合格通知を再送</button>':'')+
       '<button type="button" class="btn small danger undoCompletedBtn" data-id="'+x.id+'" data-kind="'+undoKind+'" style="margin-top:9px">'+undoLabel+'</button>'+
       '</div>';
   },'受講済み履歴はありません。','completedHistory');
 }

 if(retakeEl){
   retakeEl.innerHTML=renderCompactHistory(retakeHistory,(x)=>{
     const confirmed=[x.confirmed_date||'',x.confirmed_time||''].filter(Boolean).join(' ');
     return '<div class="completedHistoryRow">'+
       '<div class="name">'+esc(x.title||'研修')+'</div>'+
       '<div class="meta">研修生：'+esc(x.player_name||'')+
       (x.assigned_instructor?' ／ 担当教官：'+esc(x.assigned_instructor):'')+
       (confirmed?' ／ 受講日時：'+esc(confirmed):'')+
       '</div>'+
       '<div class="sub" style="margin-top:5px">再受講が必要・未解消</div>'+
       '</div>';
   },'再受講履歴はありません。','retakeHistory');
 }

 if(expiredEl){
   expiredEl.innerHTML=renderCompactHistory(expiredHistory,(x)=>{
     return '<div class="completedHistoryRow">'+
       '<div class="name">'+esc(x.title||'研修')+'</div>'+
       '<div class="meta">研修生：'+esc(x.player_name||'')+
       (x.preferred_date?' ／ 第1希望：'+esc([x.preferred_date,x.preferred_time].filter(Boolean).join(' ')):'')+
       (x.preferred_date2?' ／ 第2希望：'+esc([x.preferred_date2,x.preferred_time2].filter(Boolean).join(' ')):'')+
       (x.preferred_date3?' ／ 第3希望：'+esc([x.preferred_date3,x.preferred_time3].filter(Boolean).join(' ')):'')+
       '</div>'+
       '<div class="sub" style="margin-top:5px">期限切れ・過去申請</div>'+
       '</div>';
   },'希望日時超過の履歴はありません。','expiredHistory');
 }

 if(rankingEl){
   rankingEl.innerHTML='<div class="empty">講師実績を集計しています...</div>';
   try{
     const rr=await fetch('/api/admin/instructor-ranking?from='+encodeURIComponent(document.getElementById('perfFrom317').value)+'&to='+encodeURIComponent(document.getElementById('perfTo317').value),{headers:auth(),cache:'no-store'});
     const rd=await rr.json().catch(()=>({}));
     if(!rr.ok){
       rankingEl.innerHTML='<div class="notice error">講師回数ランキングを取得できませんでした。</div>';
     }else{
       const ranking=Array.isArray(rd.rows)?rd.rows:[];
       rankingEl.innerHTML=ranking.length?ranking.map((x,i)=>
         '<div class="instructorRankRow" style="align-items:flex-start">'+
           '<div class="instructorRankNo">'+(i+1)+'</div>'+
           '<div class="instructorRankName"><b>'+esc(x.name||'')+'</b><div class="sub" style="margin-top:2px">'+esc(x.instructor_rank||'教官')+
             ' ／ 修了 '+Number(x.completed_count||0)+' ／ 合格 '+Number(x.pass_count||0)+' ／ 再受講 '+Number(x.retake_count||0)+
             ' ／ 評価 '+(Number(x.rating_count||0)>0?Number(x.average_rating||0).toFixed(2):'―')+'</div></div>'+
           '<div class="instructorRankCount">'+Number(x.count||0)+'件</div>'+
         '</div>'
       ).join(''):'<div class="empty">講師実績はまだありません。</div>';
     }
   }catch(_){
     rankingEl.innerHTML='<div class="notice error">講師回数ランキングの集計に失敗しました。</div>';
   }
 }

 if(!displayActive.length){
   e.innerHTML=adminReservationFilter==='expired'
     ?'<div class="empty">希望日時超過は下の履歴で確認できます。</div>'
     :adminReservationFilter==='retake'
       ?'<div class="empty">再受講で処理した記録は下の「再受講履歴」で確認できます。再申請が届くと、新しい承認待ちだけがここに表示されます。</div>'
       :'<div class="empty">該当する予約はありません。</div>';
   return;
 }

 e.innerHTML=displayActive.map(x=>{
   const overdueBase=isPastConfirmedReservation(x);
   const trainingStarted=!!String(x.training_started_at||'').trim() || x.training_started===true;
   const overdue=!trainingStarted && !['completed','retake','absent','cancelled'].includes(String(x.status||'')) && overdueBase;
   const preferredText=[x.preferred_date||'',x.preferred_time||''].filter(Boolean).join(' ');
   const preferredText2=[x.preferred_date2||'',x.preferred_time2||''].filter(Boolean).join(' ');
   const preferredText3=[x.preferred_date3||'',x.preferred_time3||''].filter(Boolean).join(' ');
   const confirmedText=[x.confirmed_date||'',x.confirmed_time||''].filter(Boolean).join(' ');
   const preferenceOptions=[
     preferredText?'<option value="1" '+(Number(x.confirmed_preference)===1?'selected':'')+'>第1希望：'+esc(preferredText)+'</option>':'',
     preferredText2?'<option value="2" '+(Number(x.confirmed_preference)===2?'selected':'')+'>第2希望：'+esc(preferredText2)+'</option>':'',
     preferredText3?'<option value="3" '+(Number(x.confirmed_preference)===3?'selected':'')+'>第3希望：'+esc(preferredText3)+'</option>':''
   ].filter(Boolean).join('');
   const futureAlternatives=futureAlternativePreferences(x);
   const statusLabel=labels[x.status]||x.status;
   const instructorOptions='<option value="">担当教官なし</option>'+
     instructorRows.map(i=>'<option value="'+esc(i.name)+'" '+(x.assigned_instructor===i.name?'selected':'')+'>'+esc(i.name)+'</option>').join('');
   const border=x.status==='pending'?'#d9b33b':x.status==='reserved'?'#0b4fa3':x.status==='retake'?'#9a6700':'#a15c00';
      if(String(x.status||'')==='expired'){
     return '<div class="card" style="border-left:5px solid #b45f06">'+
       '<div class="between">'+
         '<span class="pill expired">希望日時超過</span>'+
       '</div>'+
       '<h3 style="margin:12px 0 6px">'+esc(x.title||'研修')+'</h3>'+
       '<div class="sub">研修生：'+esc(x.player_name||'研修生')+'</div>'+
       '<div class="sub" style="margin-top:7px">第1希望：'+esc([x.preferred_date,x.preferred_time].filter(Boolean).join(' ')||'未登録')+'</div>'+
       (x.preferred_date2?'<div class="sub">第2希望：'+esc([x.preferred_date2,x.preferred_time2].filter(Boolean).join(' '))+'</div>':'')+
       (x.preferred_date3?'<div class="sub">第3希望：'+esc([x.preferred_date3,x.preferred_time3].filter(Boolean).join(' '))+'</div>':'')+
       '<div class="notice" style="margin-top:8px">'+
         '<b>この申請は期限切れです。</b><br>'+
         '研修生の再申請をお待ちください。管理者側での操作は不要です。'+
       '</div>'+
     '</div>';
   }

const isFinalExam=isFinalEmploymentExamName(x.title);
   const isViolationTest=isViolationTestName(x.title);
   const isAcademicTest=!isFinalExam&&!isViolationTest&&isAcademicTestName328(x.title);
   const isPatrolPracticalExam=isPatrolPracticalExamName(x.title);
   const isJudgementExam=isFinalExam||isViolationTest||isAcademicTest;
   const examResult=String(x.exam_result||'');
   const writtenGraded=isJudgementExam&&x.written_status==='graded'&&x.written_score!==null&&x.written_score!==undefined;
   const examScore=writtenGraded?String(x.written_score):((x.exam_score===null||x.exam_score===undefined)?'':String(x.exam_score));
   const examBox=isJudgementExam
     ?'<div class="finalExamBox">'+
        '<div class="finalExamTitle">'+(isFinalExam?'本採用試験 判定':isAcademicTest?'学科テスト 判定':'違反テスト 判定')+'</div>'+
        '<div class="sub" style="margin-top:3px">試験終了後に「合格 / 不合格」を選択してください。</div>'+
        '<input type="hidden" id="examResult_'+x.id+'" value="'+esc(examResult)+'">'+
        '<div class="finalExamButtons">'+
          '<button type="button" class="finalExamBtn pass '+(examResult==='pass'?'active':'')+'" data-exam-id="'+x.id+'" data-exam-result="pass">合格</button>'+
          '<button type="button" class="finalExamBtn fail '+(examResult==='fail'?'active':'')+'" data-exam-id="'+x.id+'" data-exam-result="fail">不合格</button>'+
        '</div>'+
        (isJudgementExam?'<div class="field finalExamScore"><label>'+(writtenGraded?'筆記試験得点（採点結果）':'得点（任意・100点満点）')+'</label><input id="examScore_'+x.id+'" type="number" inputmode="numeric" min="0" max="100" step="1" placeholder="例：85" value="'+esc(examScore)+'" '+(writtenGraded?'readonly':'')+'></div>':'')+
       '</div>'
     :'';

   return '<div class="card" style="border-left:4px solid '+border+'">'+
     '<div class="between" style="gap:12px;align-items:flex-start"><div style="min-width:0">'+
     '<span class="pill '+esc(x.status)+'">'+esc(statusLabel)+'</span>'+
     (trainingStarted?'<span class="pill" style="margin-left:6px;background:#e6f6ed;color:#147d43">▶ 研修中</span>':'')+
     (overdue?'<span class="pill absent" style="margin-left:6px">開始未確認</span>':'')+
     '<div class="title" style="margin-top:7px">'+esc(x.title||'研修')+'</div>'+
     '<div class="sub" style="margin-top:5px">研修生：'+esc(x.player_name||'')+'</div>'+
     (x.affiliation?'<div class="sub">所属：'+esc(x.affiliation)+'</div>':'')+
     '<div class="sub" style="margin-top:6px;font-weight:800">第1希望：'+esc(preferredText||'未入力')+'</div>'+
     (preferredText2?'<div class="sub" style="font-weight:800">第2希望：'+esc(preferredText2)+'</div>':'')+
     (preferredText3?'<div class="sub" style="font-weight:800">第3希望：'+esc(preferredText3)+'</div>':'')+
     (confirmedText?'<div style="margin-top:8px;padding:7px 9px;border-radius:10px;background:#eef6ff;font-weight:900">✅ 確定日時：'+esc(confirmedText)+'</div>':'')+
     (trainingStarted?'<div style="margin-top:7px;padding:7px 9px;border-radius:10px;background:#eaf8ef;font-weight:900">▶ 研修開始済み：'+esc(formatTrainingStartedAt(x.training_started_at))+'</div>':'')+
     '</div></div>'+
     (overdue?'<div class="notice error" style="margin-top:10px"><b>研修開始が確認できません。</b><br>開始予定時刻を過ぎています。「研修開始」を押すか、状況に応じて受講済み・再受講・欠席へ処理してください。</div>':'')+
     instructorCourseManual325(x.title)+
     '<div class="field" style="margin-top:8px"><label>承認する日時</label><select id="reservationPreference_'+x.id+'" data-confirmed-preference="'+Number(x.confirmed_preference||0)+'"><option value="">希望日時を選択</option>'+preferenceOptions+'</select></div>'+
     (x.status==='reserved' && !trainingStarted
       ?'<button class="btn dark" style="width:100%;margin:4px 0 10px;background:#147d43;border-color:#147d43" type="button" onclick="startTrainingFromList('+Number(x.id)+')">▶ 研修開始</button>'
       :'')+
     '<div class="field"><label>状態</label>'+renderReservationStatusButtons(x.id,x.status,x.title)+'</div>'+
     '<div class="field"><label>担当教官</label><select id="reservationInstructor_'+x.id+'">'+instructorOptions+'</select></div>'+
     (isJudgementExam?'<a class="btn primary" style="display:block;text-align:center;width:100%;margin:8px 0" href="/admin/written-exam?reservation='+Number(x.id)+'&kind='+(isViolationTest?'violation':isAcademicTest?'academic':'recruitment')+'">'+(isViolationTest?'違反テスト':isAcademicTest?'学科テスト':'筆記試験')+'・受験許可・採点'+(x.written_status==='graded'?'（'+esc(String(x.written_score))+'点）':x.written_status==='submitted'?'（採点待ち）':x.written_status==='in_progress'?'（受験中）':x.written_status==='authorized'?'（許可済み）':'')+'</a>':'')+
     examBox+
     '<details class="card"><summary>研修終了時の引き継ぎ（任意）</summary>'+handoffForm320(x.id)+'</details>'+
     (overdue && futureAlternatives.length
       ?'<button class="btn dark" style="width:100%;margin-bottom:8px" type="button" onclick="reapproveReservationFromList('+Number(x.id)+')">別候補で再承認</button>'
       :'')+
     '<button class="btn primary" style="width:100%" type="button" onclick="saveReservationFromList('+Number(x.id)+')">変更を保存</button>'+
     (x.note?'<div class="sub" style="margin-top:8px">備考：'+esc(x.note)+'</div>':'')+
   '</div>';
 }).join('');
 }catch(err){
   console.error('loadReservationControl failed',err);
   e.innerHTML='<div class="notice error">予約一覧の表示中にエラーが発生しました。更新ボタンを押して再読み込みしてください。</div>';
   if(completedEl && !completedEl.innerHTML.trim()){
     completedEl.innerHTML='<div class="notice error">受講済み履歴を表示できませんでした。</div>';
   }
   if(expiredEl && !expiredEl.innerHTML.trim()){
     expiredEl.innerHTML='<div class="notice error">希望日時超過履歴を表示できませんでした。</div>';
   }
 }
}

function chooseReservationStatus(id,status){
 const hidden=document.getElementById('reservationStatus_'+id);
 if(hidden) hidden.value=status;
 document.querySelectorAll('.adminStatusBtn[data-reservation-id="'+id+'"]').forEach(btn=>{
   btn.classList.toggle('active',btn.dataset.status===status);
 });
}
function renderReservationStatusButtons(id,currentStatus,title=''){
 const normalized=['reserved','completed','retake','absent','cancelled'].includes(currentStatus)?currentStatus:'reserved';
 const isPatrolPracticalExam=isPatrolPracticalExamName(title);
 const completedLabel=isPatrolPracticalExam?'合格':'受講済み';
 return '<input type="hidden" id="reservationStatus_'+id+'" value="'+esc(normalized)+'">'+
   '<div class="adminStatusButtons">'+
     '<button type="button" class="adminStatusBtn '+(normalized==='reserved'?'active':'')+'" data-reservation-id="'+id+'" data-status="reserved">予約確定</button>'+
     '<button type="button" class="adminStatusBtn '+(normalized==='completed'?'active':'')+'" data-reservation-id="'+id+'" data-status="completed">'+completedLabel+'</button>'+
     '<button type="button" class="adminStatusBtn '+(normalized==='retake'?'active':'')+'" data-reservation-id="'+id+'" data-status="retake">再受講</button>'+
     '<button type="button" class="adminStatusBtn '+(normalized==='absent'?'active':'')+'" data-reservation-id="'+id+'" data-status="absent">欠席</button>'+
     '<button type="button" class="adminStatusBtn '+(normalized==='cancelled'?'active':'')+'" data-reservation-id="'+id+'" data-status="cancelled">キャンセル</button>'+
   '</div>';
}


document.addEventListener('click',e=>{
 if(e.target?.id==='checkDiscordWebhookBtn')checkDiscordWebhookStatus();
 if(e.target?.id==='testDiscordWebhookBtn')testDiscordWebhook();
});
document.addEventListener('click',e=>{
 const btn=e.target.closest?.('.undoCompletedBtn');
 if(!btn)return;
 undoCompletedReservation(Number(btn.dataset.id||0),String(btn.dataset.kind||'completed'));
});

async function undoCompletedReservation(id,kind='completed'){
 if(!id)return;
 const messages={
   recognition:'この「既修了認定」を取り消しますか？\n\nこの研修は未修了へ戻り、進捗も再計算されます。',
   orientation:'オリエンテーションの受講済みを取り消して「未」に戻しますか？\n\n進捗も再計算されます。',
   completed:'この研修の「受講済み」を取り消しますか？\n\n未修了へ戻し、研修生が再申請できる状態にします。\n修了印・受講日・試験判定を解除します。\n本人へのDiscord DMは送信しません。'
 };
 if(!confirm(messages[kind]||messages.completed))return;

 const r=await fetch('/api/admin/reservations/'+id+'/undo-completed',{
   method:'POST',
   headers:auth()
 });
 const d=await r.json().catch(()=>({}));
 if(!r.ok){
   alert(d.error||'受講済みを取り消せませんでした');
   return;
 }
 alert(d.message||'取り消しました。');
 await loadReservationControl();
 await loadAdmin();
 if(document.getElementById('traineeSection')?.style.display!=='none'){
   await loadTrainees();
 }
}

document.addEventListener('click',e=>{
 const btn=e.target.closest?.('.finalExamBtn');
 if(!btn)return;
 const id=Number(btn.dataset.examId||0);
 const result=String(btn.dataset.examResult||'');
 if(!id || !['pass','fail'].includes(result))return;
 const hidden=document.getElementById('examResult_'+id);
 if(hidden)hidden.value=result;
 document.querySelectorAll('.finalExamBtn[data-exam-id="'+id+'"]').forEach(b=>{
   b.classList.toggle('active',b.dataset.examResult===result);
 });
 // 合格 = 受講済み / 不合格 = 再受講
 chooseReservationStatus(id,result==='pass'?'completed':'retake');
});

document.addEventListener('click',e=>{
 const btn=e.target.closest?.('.adminStatusBtn');
 if(!btn)return;
 const id=Number(btn.dataset.reservationId||0);
 const status=String(btn.dataset.status||'');
 if(id&&status)chooseReservationStatus(id,status);
});

async function startTrainingFromList(id){
 if(!id)return;
 if(!confirm('この研修を開始しますか？\n\n開始時刻が記録されます。'))return;
 try{
   const r=await fetch('/api/admin/reservations/'+Number(id),{
     method:'PATCH',
     headers:auth(),
     body:JSON.stringify({start_training:true})
   });
   const raw=await r.text();
   let d={};
   try{d=raw?JSON.parse(raw):{}}catch(_){d={detail:raw}}
   if(!r.ok){
     const detail=d.detail?('\n詳細：'+d.detail):'';
     alert((d.error||'研修開始を記録できませんでした')+'\nHTTP '+r.status+detail);
     return;
   }
   alert(d.already_started?'この研修はすでに開始済みです。':'研修開始を記録しました。');
   await loadReservationControl();
   await loadAdmin();
 }catch(e){
   alert('通信エラーで研修開始を記録できませんでした。\n'+String(e?.message||e));
 }
}

async function reapproveReservationFromList(id){
 const preferenceEl=document.getElementById('reservationPreference_'+id);
 const instructorEl=document.getElementById('reservationInstructor_'+id);
 const statusEl=document.getElementById('reservationStatus_'+id);
 const selected=Number(preferenceEl?.value||0);
 const current=Number(preferenceEl?.dataset.confirmedPreference||0);
 const assigned=String(instructorEl?.value||'').trim();

 if(!selected){
   alert('別候補の希望日時を選択してください。');
   return;
 }
 if(selected===current){
   alert('現在の確定日時とは別の候補を選択してください。');
   return;
 }
 if(!assigned){
   alert('担当教官を選択してください。');
   return;
 }

 if(statusEl)statusEl.value='reserved';
 document.querySelectorAll('.adminStatusBtn[data-reservation-id="'+id+'"]').forEach(btn=>{
   btn.classList.toggle('active',btn.dataset.status==='reserved');
 });

 if(!confirm('選択した別候補の日時で再承認しますか？\n研修生本人へDiscord DMで新しい確定日時を通知します。'))return;

 try{
   const r=await fetch('/api/admin/reservations/'+id,{
     method:'PATCH',
     headers:auth(),
     body:JSON.stringify({
       status:'reserved',
       assigned_instructor:assigned,
       confirmed_preference:selected,
       reapprove_alternative:true
     })
   });
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     alert((d.error||'再承認できませんでした')+(d.detail?'\n'+d.detail:''));
     return;
   }
   alert('別候補の日時で再承認しました。');
   await loadReservationControl();
   await loadAdmin();
 }catch(_){
   alert('通信エラーで再承認できませんでした。');
 }
}

function examNotifyMessage(d){return d.reason==='no_webhook'?'合格通知用Webhookが未設定です':d.reason==='already_sent'?'送信済みです（重複送信なし）':d.status?'Discord送信エラー：HTTP '+d.status:'合格通知を送信できませんでした：'+(d.reason||'不明');}
async function retryExamPassNotification(id){if(!confirm('合格者チャンネルへの通知を確認・再送しますか？'))return;try{const r=await fetch('/api/admin/reservations/'+id+'/exam-pass-notify',{method:'POST',headers:auth()});const d=await r.json();alert(d.sent?'合格通知を送信しました。':examNotifyMessage(d));}catch(e){alert('通信エラー');}}
async function saveReservationFromList(id){
 const statusEl=document.getElementById('reservationStatus_'+id);
 const instructorEl=document.getElementById('reservationInstructor_'+id);
 const preferenceEl=document.getElementById('reservationPreference_'+id);
 const status=statusEl?statusEl.value:'';
 const assigned_instructor=instructorEl?instructorEl.value.trim():'';
 const confirmed_preference=preferenceEl?Number(preferenceEl.value||0):0;
 const examResultEl=document.getElementById('examResult_'+id);
 const examScoreEl=document.getElementById('examScore_'+id);
 const exam_result=examResultEl?String(examResultEl.value||''):'';
 const examScoreRaw=examScoreEl?String(examScoreEl.value||'').trim():'';
 const exam_score=examScoreRaw===''?null:Number(examScoreRaw);

 if(examScoreRaw!=='' && (!Number.isInteger(exam_score) || exam_score<0 || exam_score>100)){
   alert('得点は0〜100の整数で入力してください。');
   return;
 }

 if(examResultEl && ['completed','retake'].includes(status) && !['pass','fail'].includes(exam_result)){
   alert('「合格 / 不合格」を選択してください。');
   return;
 }

 if(status==='reserved' && !confirmed_preference){
   alert('予約確定にする場合は、第1〜第3希望から承認する日時を選択してください。');
   return;
 }
 if(status==='reserved' && !assigned_instructor){
   alert('予約確定にする場合は担当教官を選択してください。');
   return;
 }
 const isPatrolPracticalExam=isPatrolPracticalExamName((document.querySelector('[data-reservation-id="'+id+'"]')||{}).closest?.('.card')?.querySelector('.title')?.textContent||'');
 const label=(status==='completed' && isPatrolPracticalExam)?'合格':(labels[status]||status);
 const confirmText=status==='cancelled'
   ?'この予約をキャンセルしますか？\n研修生本人へDiscord DMで通知されます。'
   :status==='retake'?'この研修を「再受講」にしますか？\n修了扱いにはならず、本人へ再受講DMを送ります。':'この予約を「'+label+'」に変更しますか？';
 if(!confirm(confirmText))return;

 try{
   const r=await fetch('/api/admin/reservations/'+id,{
     method:'PATCH',
     headers:auth(),
     body:JSON.stringify({status,assigned_instructor,confirmed_preference,exam_result,exam_score,exam_reason:examResultEl?(prompt("試験結果の変更理由（初回判定は空欄可）")||""):"",handoff:handoffInput320(id)})
   });
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     alert((d.error||'変更できませんでした')+(d.detail?'\n'+d.detail:''));
     return;
   }
   if(d.exam_pass_notification && !d.exam_pass_notification.ok)alert("研修結果は保存済みです。"+examNotifyMessage(d.exam_pass_notification));
   await loadReservationControl();
   await loadAdmin();
 }catch(e){
   alert('通信エラーで変更できませんでした。');
 }
}

let instructorRows=[];
async function loadInstructors(){
 const r=await fetch('/api/admin/instructors',{headers:auth(),cache:'no-store'});
 if(r.status===401)return logout();
 const d=await r.json().catch(()=>[]);
 if(!r.ok){document.getElementById('instructorList').innerHTML='<div class="notice error">'+esc(d.error||'教官を取得できませんでした')+'</div>';return}
 instructorRows=d;
 const status185=document.getElementById('ownerInstructorStatus185');
 if(status185){status185.textContent='';if(currentAdminRole==='owner'){try{const sr=await fetch('/teacher/owner-register?status=1',{cache:'no-store'});const st=await sr.json();if(!sr.ok)status185.textContent=st.error||'登録状況を確認できません';else if(st.registered){status185.textContent='兼任登録済み：'+st.instructor.name+(d.some(x=>Number(x.id)===Number(st.instructor.id))?'（一覧反映済み）':'（一覧未反映：再読み込みしてください）');}else if(st.conflict)status185.textContent='Discord連携が重複しています';else{const link=document.createElement('a');link.href='/teacher/owner-register';link.className='btn small';link.textContent='教官として登録';status185.appendChild(link);}}catch(e){status185.textContent='登録状況を取得できません';}}}
 renderInstructors();
 refreshInstructorSelect();
 refreshAvailabilityInstructorSelect();
 await Promise.all([loadInstructorAvailability(),loadInstructorPerformance()]);
}
const INSTRUCTOR_RANKS=['研修補佐','教官','上級教官','主任教官','統括教官'];
function normalizeInstructorRank(v){
 const s=String(v||'').trim();
 return INSTRUCTOR_RANKS.includes(s)?s:'教官';
}
function renderInstructors(){
 const e=document.getElementById('instructorList');
 if(!instructorRows.length){e.innerHTML='<div class="empty">まだ教官は登録されていません。</div>';return}
 e.innerHTML=instructorRows.map(x=>{
   const rank=normalizeInstructorRank(x.instructor_rank);
   return '<div class="card"><div class="between" style="align-items:flex-start"><div style="min-width:0;flex:1"><div class="title">'+esc(x.name)+'</div><div class="sub" style="margin-top:4px">現在のランク：<b>'+esc(rank)+'</b></div>'+
   '<div class="field" style="margin:8px 0 0"><label>教官ランク</label><select data-instructor-rank-id="'+x.id+'">'+
   INSTRUCTOR_RANKS.map(r=>'<option value="'+esc(r)+'" '+(r===rank?'selected':'')+'>'+esc(r)+'</option>').join('')+
   '</select></div></div><div class="row" style="margin-left:8px"><button class="btn small danger" data-delete-instructor="'+x.id+'">削除</button></div></div></div>';
 }).join('');
 if(currentAdminRole!=='owner')document.querySelectorAll('[data-delete-instructor],[data-instructor-rank-id]').forEach(e=>e.disabled=true);
 document.querySelectorAll('[data-delete-instructor]').forEach(b=>b.addEventListener('click',()=>deleteInstructor(Number(b.dataset.deleteInstructor))));
 document.querySelectorAll('[data-instructor-rank-id]').forEach(s=>s.addEventListener('change',()=>updateInstructorRank(Number(s.dataset.instructorRankId),s.value)));
}
function refreshInstructorSelect(selected){
 const sel=document.getElementById('instructor');
 if(!sel)return;
 sel.innerHTML='<option value="">担当者なし</option>'+instructorRows.map(x=>'<option value="'+esc(x.name)+'">'+esc(x.name)+'［'+esc(normalizeInstructorRank(x.instructor_rank))+'］</option>').join('');
 if(selected)sel.value=selected;
}

async function loadInstructorPerformance(){
 const list=document.getElementById('instructorPerformanceList');
 const summary=document.getElementById('instructorPerformanceSummary');
 if(!list)return;
 list.innerHTML='<div class="empty">教官実績を集計しています...</div>';
 if(summary)summary.textContent='集計中...';
 try{
   const r=await fetch('/api/admin/instructor-ranking',{headers:auth(),cache:'no-store'});
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     list.innerHTML='<div class="notice error">'+esc(d.error||'教官実績を取得できませんでした')+'</div>';
     if(summary)summary.textContent='集計に失敗しました';
     return;
   }
   const rows=Array.isArray(d.rows)?d.rows:[];
   if(summary){
     const rated=rows.filter(x=>Number(x.rating_count||0)>0).length;
     summary.textContent='登録教官 '+rows.length+'名 ／ 集計対象研修 '+Number(d.total_sessions||0)+'件 ／ 評価あり '+rated+'名';
   }
   if(!rows.length){
     list.innerHTML='<div class="empty">登録済み教官がいません。</div>';
     return;
   }
   list.innerHTML=rows.map((x,i)=>{
     const ratingCount=Number(x.rating_count||0);
     const avg=Number(x.average_rating||0);
     const ratingText=ratingCount>0?(avg.toFixed(2)+' / 5.00（'+ratingCount+'件）'):'評価なし';
     const last=String(x.last_assigned_date||'').trim()||'実績なし';
     return '<div class="card" style="margin:8px 0;padding:11px">'+
       '<div class="between" style="align-items:flex-start">'+
         '<div style="min-width:0;flex:1">'+
           '<div class="title" style="font-size:15px">'+esc(x.name||'教官')+'</div>'+
           '<div class="sub" style="margin-top:3px">ランク：<b>'+esc(x.instructor_rank||'教官')+'</b> ／ 最終担当：'+esc(last)+'</div>'+
         '</div>'+
         '<span class="pill">'+(i+1)+'位</span>'+
       '</div>'+
       '<div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px;margin-top:10px">'+
         '<div style="padding:8px;border:1px solid #ead0cd;border-radius:9px"><div class="sub">担当研修</div><div style="font-size:18px;font-weight:1000">'+Number(x.count||0)+'件</div></div>'+
         '<div style="padding:8px;border:1px solid #ead0cd;border-radius:9px"><div class="sub">修了</div><div style="font-size:18px;font-weight:1000">'+Number(x.completed_count||0)+'件</div></div>'+
         '<div style="padding:8px;border:1px solid #ead0cd;border-radius:9px"><div class="sub">合格</div><div style="font-size:18px;font-weight:1000">'+Number(x.pass_count||0)+'件</div></div>'+
         '<div style="padding:8px;border:1px solid #ead0cd;border-radius:9px"><div class="sub">再受講</div><div style="font-size:18px;font-weight:1000">'+Number(x.retake_count||0)+'件</div></div>'+
       '</div>'+
       '<div style="margin-top:8px;padding:9px;border-radius:9px;background:#fff9df"><div class="sub">研修生からの平均教官評価</div><div style="font-size:15px;font-weight:1000;margin-top:2px">★ '+esc(ratingText)+'</div></div>'+
     '</div>';
   }).join('');
 }catch(_){
   list.innerHTML='<div class="notice error">教官実績の集計に失敗しました。</div>';
   if(summary)summary.textContent='集計に失敗しました';
 }
}

function refreshAvailabilityInstructorSelect(){
 const sel=document.getElementById('availabilityInstructor');
 if(!sel)return;
 const current=sel.value;
 sel.innerHTML='<option value="">教官を選択...</option>'+
   instructorRows.map(x=>'<option value="'+esc(x.name)+'">'+esc(x.name)+'［'+esc(normalizeInstructorRank(x.instructor_rank))+'］</option>').join('');
 if(current)sel.value=current;
}

let availabilityMode='slots';
let selectedAvailabilitySlots=[];

function buildAvailabilitySlotButtons(){
 const box=document.getElementById('availabilitySlotButtons');
 if(!box)return;
 const times=[];
 for(let h=0;h<24;h++){
   for(const m of [0,30]){
     times.push(String(h).padStart(2,'0')+':'+String(m).padStart(2,'0'));
   }
 }
 box.innerHTML=times.map(t=>
   '<button type="button" class="availabilitySlotBtn" data-time="'+t+'">'+t+'〜</button>'
 ).join('');
 box.querySelectorAll('.availabilitySlotBtn').forEach(btn=>{
   btn.addEventListener('click',()=>{
     const t=btn.dataset.time;
     if(selectedAvailabilitySlots.includes(t)){
       selectedAvailabilitySlots=selectedAvailabilitySlots.filter(x=>x!==t);
       btn.classList.remove('selected');
     }else{
       selectedAvailabilitySlots.push(t);
       selectedAvailabilitySlots.sort();
       btn.classList.add('selected');
     }
   });
 });
}

function setAvailabilityMode(mode){
 availabilityMode=mode==='range'?'range':'slots';
 const slot=document.getElementById('availabilitySlotMode');
 const range=document.getElementById('availabilityRangeMode');
 const b1=document.getElementById('availabilityModeSlots');
 const b2=document.getElementById('availabilityModeRange');
 if(slot)slot.style.display=availabilityMode==='slots'?'block':'none';
 if(range)range.style.display=availabilityMode==='range'?'block':'none';
 if(b1)b1.className='btn small '+(availabilityMode==='slots'?'dark':'');
 if(b2)b2.className='btn small '+(availabilityMode==='range'?'dark':'');
}

async function saveInstructorAvailability(){
 const instructor=String(document.getElementById('availabilityInstructor')?.value||'').trim();
 const start_date=String(document.getElementById('availabilityStartDate')?.value||'').trim();
 const end_date=String(document.getElementById('availabilityEndDate')?.value||start_date).trim()||start_date;
 const weekdays=[...document.querySelectorAll('.availabilityWeekday:checked')].map(x=>Number(x.value));

 if(!instructor){noticeInAdmin('availabilityMsg','教官を選択してください','error');return}
 if(!start_date){noticeInAdmin('availabilityMsg','開始日を選択してください','error');return}
 if(!weekdays.length){noticeInAdmin('availabilityMsg','曜日を1つ以上選択してください','error');return}

 const btn=document.getElementById('saveAvailabilityBtn');
 btn.disabled=true;btn.textContent='登録中...';

 try{
   let payload={instructor,start_date,end_date,weekdays,mode:availabilityMode};

   if(availabilityMode==='slots'){
     if(!selectedAvailabilitySlots.length){
       noticeInAdmin('availabilityMsg','開始時刻を1つ以上選択してください','error');
       return;
     }
     payload.slots=[...selectedAvailabilitySlots];
   }else{
     const start_time=String(document.getElementById('availabilityStartTime')?.value||'').trim();
     const end_time=String(document.getElementById('availabilityEndTime')?.value||'').trim();
     if(!start_time||!end_time){
       noticeInAdmin('availabilityMsg','開始時間と終了時間を選択してください','error');
       return;
     }
     if(start_time>=end_time){
       noticeInAdmin('availabilityMsg','終了時間は開始時間より後にしてください','error');
       return;
     }
     payload.start_time=start_time;
     payload.end_time=end_time;
   }

   const r=await fetch('/api/admin/instructor-availability/bulk',{
     method:'POST',headers:auth(),body:JSON.stringify(payload)
   });
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     noticeInAdmin('availabilityMsg',d.error||'登録できませんでした','error');
     return;
   }

   noticeInAdmin(
     'availabilityMsg',
     '空き時間を '+Number(d.inserted||0)+'件 登録しました',
     'success'
   );
   await loadInstructorAvailability();
 }finally{
   btn.disabled=false;
   btn.textContent='空き時間を登録';
 }
}

async function loadInstructorAvailability(){
 const box=document.getElementById('availabilityList');
 if(!box)return;
 const r=await fetch('/api/admin/instructor-availability',{headers:auth()});
 const d=await r.json().catch(()=>[]);
 if(!r.ok){box.innerHTML='<div class="notice error">'+esc(d.error||'取得できませんでした')+'</div>';return}
 if(!Array.isArray(d)||!d.length){box.innerHTML='<div class="empty">今後の空き時間はまだ登録されていません。</div>';return}
 box.innerHTML=d.map(x=>
   '<div class="availabilityRow"><div class="between">'+
     '<div><div class="availabilityDate">'+esc(x.available_date)+'　'+esc(x.start_time)+'〜'+esc(x.end_time)+'</div>'+
     '<div class="availabilityMeta">'+esc(x.instructor_name)+'</div></div>'+
     '<button type="button" class="btn small danger" onclick="deleteInstructorAvailability('+Number(x.id)+')">削除</button>'+
   '</div></div>'
 ).join('');
}

async function deleteInstructorAvailability(id){
 if(!confirm('この空き時間を削除しますか？'))return;
 const r=await fetch('/api/admin/instructor-availability/'+Number(id),{method:'DELETE',headers:auth()});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'削除できませんでした');return}
 await loadInstructorAvailability();
}
async function createInstructor(){
 const name=document.getElementById('instructorName').value.trim();
 const instructor_rank=normalizeInstructorRank(document.getElementById('instructorRank')?.value||'教官');
 if(!name){noticeInAdmin('instructorMsg','教官名を入力してください','error');return}
 const btn=document.getElementById('createInstructorBtn');btn.disabled=true;btn.textContent='登録中...';
 try{
   const r=await fetch('/api/admin/instructors',{method:'POST',headers:auth(),body:JSON.stringify({name,instructor_rank})});
   const d=await r.json().catch(()=>({}));
   if(!r.ok){noticeInAdmin('instructorMsg',d.error||'登録できませんでした','error');return}
   document.getElementById('instructorName').value='';
   const rankEl=document.getElementById('instructorRank');if(rankEl)rankEl.value='教官';
   noticeInAdmin('instructorMsg','教官を登録しました','success');
   await loadInstructors();
 }finally{btn.disabled=false;btn.textContent='教官を登録'}
}
async function updateInstructorRank(id,rank){
 const normalized=normalizeInstructorRank(rank);
 const r=await fetch('/api/admin/instructors/'+Number(id)+'/rank',{method:'PATCH',headers:auth(),body:JSON.stringify({instructor_rank:normalized})});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'教官ランクを変更できませんでした');await loadInstructors();return}
 noticeInAdmin('instructorMsg','教官ランクを「'+normalized+'」に変更しました','success');
 await loadInstructors();
}
async function deleteInstructor(id){
 if(!confirm('この教官を削除しますか？\\n既存研修の担当者名はそのまま残ります。'))return;
 const r=await fetch('/api/admin/instructors/'+id,{method:'DELETE',headers:auth()});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'削除できませんでした');return}
 await loadInstructors();
}

function isFinalEmploymentExamName(v){const s=String(v||'').trim();return s.includes('本採用')&&s.includes('試験')}
function isAcademicTestName328(v){const s=String(v||'').trim();return (s.includes('学科')&&(s.includes('テスト')||s.includes('試験')))||s.includes('中間試験')}
function isViolationTestName(v){const s=String(v||'').trim();return s==='違反テスト'||(s.includes('違反')&&s.includes('テスト'))}
function isPatrolPracticalExamName(v){const s=String(v||'').trim();return s==='指名手配及び市内巡回の実技試験'||(s.includes('指名手配')&&s.includes('市内巡回')&&s.includes('実技')&&s.includes('試験'))}
function isOrientationProgramName(v){return String(v||'').trim()==='オリエンテーション'}
function isOrientationHistoryName(v){return String(v||'').trim()==='オリエンテーション'}
let programRows=[];
async function loadPrograms(){
 const r=await fetch('/api/admin/programs',{headers:auth()});
 if(r.status===401)return logout();
 const d=await r.json().catch(()=>[]);
 if(!r.ok){document.getElementById('programList').innerHTML='<div class="notice error">'+esc(d.error||'研修プログラムを取得できませんでした')+'</div>';return}
 programRows=d;renderPrograms();
}
function renderPrograms(){
 const e=document.getElementById('programList');
 if(!programRows.length){e.innerHTML='<div class="empty">まだ研修プログラムはありません。</div>';return}
 e.innerHTML=programRows.map((p,i)=>{
   const minRank=normalizeInstructorRank(p.min_instructor_rank||'教官');
   return '<div class="card"><div class="between"><div style="min-width:0;flex:1"><div class="title">'+esc(p.display_name||p.name)+'</div>'+
   ((p.display_description||p.description)?'<div class="sub" style="margin-top:6px;white-space:pre-wrap">'+esc(p.display_description||p.description)+'</div>':'')+
   '<div class="sub" style="margin-top:7px">'+(isOrientationProgramName(p.display_name||p.name)?'オリエンテーションは申請制ではありません。研修生管理で「済 / 未」を設定します。':'研修生はこのプログラムへ直接申請します。')+'</div>'+
   '<div class="field" style="margin:9px 0 0"><label>担当できる最低教官ランク</label><select data-program-min-rank="'+p.id+'">'+
   INSTRUCTOR_RANKS.map(r=>'<option value="'+esc(r)+'" '+(r===minRank?'selected':'')+'>'+esc(r)+(r==='統括教官'?'のみ':'以上')+'</option>').join('')+
   '</select><div class="sub" style="margin-top:4px">'+esc(minRank)+(minRank==='統括教官'?'のみ':'以上')+'が担当可能</div></div>'+
   '</div><div class="row"><button class="btn small" data-move-program="'+p.id+'" data-dir="-1" '+(i===0?'disabled':'')+'>↑</button><button class="btn small" data-move-program="'+p.id+'" data-dir="1" '+(i===programRows.length-1?'disabled':'')+'>↓</button><button class="btn small" data-edit-program="'+p.id+'">編集</button><button class="btn small danger" data-delete-program="'+p.id+'">削除</button></div></div></div>';
 }).join('');
 document.querySelectorAll('[data-move-program]').forEach(b=>b.addEventListener('click',()=>moveProgram(Number(b.dataset.moveProgram),Number(b.dataset.dir))));
 document.querySelectorAll('[data-edit-program]').forEach(b=>b.addEventListener('click',()=>editProgram(Number(b.dataset.editProgram))));
 document.querySelectorAll('[data-delete-program]').forEach(b=>b.addEventListener('click',()=>deleteProgram(Number(b.dataset.deleteProgram))));
 document.querySelectorAll('[data-program-min-rank]').forEach(s=>s.addEventListener('change',()=>updateProgramMinRank(Number(s.dataset.programMinRank),s.value)));
}
async function editProgram(id){
 const p=programRows.find(x=>Number(x.id)===Number(id));
 if(!p)return;
 const name=prompt('学科名を編集',p.display_name||p.name||'');
 if(name===null)return;
 const cleanName=name.trim();
 if(!cleanName){alert('学科名は空にできません');return}
 const description=prompt('フリー記入欄を編集',p.display_description||p.description||'');
 if(description===null)return;
 const r=await fetch('/api/admin/programs/'+id,{method:'PATCH',headers:auth(),body:JSON.stringify({name:cleanName,description:description.trim()})});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'編集できませんでした');return}
 await loadPrograms();
 alert('学科名を更新しました');
}
async function updateProgramMinRank(id,rank){
 const min_instructor_rank=normalizeInstructorRank(rank);
 const p=programRows.find(x=>Number(x.id)===Number(id));
 if(!p)return;
 const r=await fetch('/api/admin/programs/'+id,{method:'PATCH',headers:auth(),body:JSON.stringify({
   name:String(p.display_name||p.name||'').trim(),
   description:String(p.display_description||p.description||'').trim(),
   min_instructor_rank
 })});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'最低教官ランクを変更できませんでした');await loadPrograms();return}
 noticeInAdmin('programMsg','最低教官ランクを「'+min_instructor_rank+(min_instructor_rank==='統括教官'?'のみ':'以上')+'」に変更しました','success');
 await loadPrograms();
}
async function createProgram(){
 const name=document.getElementById('programName').value.trim();
 const description=document.getElementById('programDescription').value.trim();
 const min_instructor_rank=normalizeInstructorRank(document.getElementById('programMinInstructorRank')?.value||'教官');
 if(!name){noticeInAdmin('programMsg','研修名を入力してください','error');return}
 const btn=document.getElementById('createProgramBtn');btn.disabled=true;btn.textContent='作成中...';
 try{
   const r=await fetch('/api/admin/programs',{method:'POST',headers:auth(),body:JSON.stringify({name,description,min_instructor_rank})});
   const d=await r.json().catch(()=>({}));
   if(!r.ok){noticeInAdmin('programMsg',d.error||'作成できませんでした','error');return}
   document.getElementById('programName').value='';
   document.getElementById('programDescription').value='';
   const minRankEl=document.getElementById('programMinInstructorRank');if(minRankEl)minRankEl.value='教官';
   noticeInAdmin('programMsg','研修プログラムを作成しました','success');
   await loadPrograms();
 }finally{btn.disabled=false;btn.textContent='研修プログラムを作成'}
}
function noticeInAdmin(id,t,c){document.getElementById(id).innerHTML='<div class="notice '+(c||'')+'">'+esc(t)+'</div>'}
async function moveProgram(id,dir){
 const r=await fetch('/api/admin/programs/'+id+'/move',{method:'POST',headers:auth(),body:JSON.stringify({direction:dir})});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'並び替えできませんでした');return}
 await loadPrograms();
}
async function deleteProgram(id){
 if(!confirm('この研修プログラムを削除しますか？'))return;
 const r=await fetch('/api/admin/programs/'+id,{method:'DELETE',headers:auth()});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'削除できませんでした');return}
 await loadPrograms();
}


let recordRows=[];
let calendarMonthCursor=new Date();
calendarMonthCursor=new Date(calendarMonthCursor.getFullYear(),calendarMonthCursor.getMonth(),1);

async function loadTraineeRecords(){
 const sel=document.getElementById('recordTraineeSelect');
 const view=document.getElementById('traineeRecordView');
 if(!sel||!view)return;
 const r=await fetch('/api/admin/trainees',{headers:auth(),cache:'no-store'});
 const d=await r.json().catch(()=>[]);
 if(!r.ok){view.innerHTML='<div class="notice error">'+esc(d.error||'研修生を取得できませんでした')+'</div>';return}
 recordRows=Array.isArray(d)?d:[];
 const current=sel.value;
 sel.innerHTML='<option value="">研修生を選択...</option>'+recordRows.map(x=>'<option value="'+Number(x.id)+'">'+esc(x.player_name||x.login_name||'研修生')+'</option>').join('');
 if(current&&recordRows.some(x=>String(x.id)===String(current)))sel.value=current;
 if(sel.value)await loadTraineeRecordDetail(Number(sel.value));
}
async function loadTraineeRecordDetail(id){
 const view=document.getElementById('traineeRecordView');
 if(!view)return;
 view.innerHTML='<div class="empty">カルテを読み込んでいます...</div>';
 const r=await fetch('/api/admin/trainee-records/'+Number(id),{headers:auth(),cache:'no-store'});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){view.innerHTML='<div class="notice error">'+esc(d.error||'カルテを取得できませんでした')+'</div>';return}

 const p=d.profile||{},
       history=Array.isArray(d.history)?d.history:[],
       stats=d.stats||{},
       cycle=d.cycle_info||{},
       requirements=Array.isArray(d.requirements)?d.requirements:[];

 const total=Number(cycle.total||requirements.length||0);
 const completedUnique=Number(cycle.completed||0);
 const percent=total>0?Math.max(0,Math.min(100,Math.round((completedUnique/total)*100))):0;

 const historyDates=history.map(x=>String(x.completed_at||x.confirmed_date||'').slice(0,10)).filter(x=>/^\d{4}-\d{2}-\d{2}$/.test(x)).sort();
 const latestDate=historyDates.length?historyDates[historyDates.length-1]:'―';

 const retakeNeeded=requirements.filter(x=>x.state==='retake');
 const unfinished=requirements.filter(x=>x.state==='uncompleted');
 const scheduled=requirements.filter(x=>x.state==='scheduled');

 const stateLabel=p.all_completed_at?'全研修修了':'研修中';
 const summaryHtml=
   '<div class="card" style="padding:14px;border:1px solid #ccd8e5;background:linear-gradient(180deg,#fff,#f8fbff)">'+
     '<div class="between" style="align-items:flex-start;gap:10px">'+
       '<div style="min-width:0"><div class="title" style="font-size:21px">'+esc(p.player_name||p.login_name||'研修生')+'</div><div class="sub" style="margin-top:3px">'+esc(p.discord_id||'Discord ID未登録')+'</div></div>'+
       '<span class="pill" style="'+(p.all_completed_at?'background:#e8f6ee;color:#147d43':'background:#edf2f8;color:#40556c')+'">'+stateLabel+'</span>'+
     '</div>'+
     '<div style="margin-top:14px"><div class="between"><div style="font-weight:1000">研修進捗</div><div style="font-size:14px;font-weight:1000">'+completedUnique+' / '+(total||'―')+' 修了</div></div>'+
       '<div style="height:12px;border-radius:999px;background:#e6ebf1;overflow:hidden;margin-top:7px"><div style="height:100%;width:'+percent+'%;background:#1659a7;border-radius:999px"></div></div>'+
       '<div class="sub" style="margin-top:5px">'+percent+'% 完了</div>'+
     '</div>'+
     '<div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin-top:12px">'+
       '<div style="padding:9px 7px;border:1px solid #dce4ed;border-radius:11px;background:#fff"><div class="sub">最終受講日</div><div style="font-size:13px;font-weight:1000;margin-top:3px">'+esc(latestDate)+'</div></div>'+
       '<div style="padding:9px 7px;border:1px solid #f0c9c4;border-radius:11px;background:#fffafa"><div class="sub">再受講履歴</div><div style="font-size:18px;font-weight:1000;margin-top:3px;color:#a43b32">'+Number(stats.retake||0)+'件</div></div>'+
       '<div style="padding:9px 7px;border:1px solid #cfe5d8;border-radius:11px;background:#f9fffb"><div class="sub">合格</div><div style="font-size:18px;font-weight:1000;margin-top:3px;color:#147d43">'+Number(stats.pass||0)+'件</div></div>'+
     '</div>'+
   '</div>';

 let attentionRows=[];
 retakeNeeded.forEach(x=>attentionRows.push({icon:'🔴',label:'再受講',title:x.title,bg:'#fff5f4',border:'#efb7b1',color:'#a23830'}));
 unfinished.forEach(x=>attentionRows.push({icon:'○',label:'未修了',title:x.title,bg:'#fffaf0',border:'#ead08b',color:'#7c5b00'}));
 scheduled.forEach(x=>attentionRows.push({icon:'📅',label:'予約中',title:x.title,bg:'#f3f7ff',border:'#c8d8f2',color:'#245b9e'}));

 const attentionHtml=
   '<div class="section" style="margin-top:13px">現在の要確認</div>'+
   '<div class="card" style="padding:10px">'+
     (attentionRows.length
       ?attentionRows.map(x=>'<div style="display:flex;align-items:center;gap:9px;padding:9px 10px;border:1px solid '+x.border+';background:'+x.bg+';border-radius:10px;margin-top:6px"><span>'+x.icon+'</span><div style="min-width:0;flex:1"><div style="font-size:10px;font-weight:900;color:'+x.color+'">'+x.label+'</div><div style="font-weight:1000;font-size:13px;margin-top:1px">'+esc(x.title||'研修')+'</div></div></div>').join('')
       :'<div class="empty">現在、要確認の研修はありません。</div>')+
   '</div>';

 const memoHtml=
   '<div class="section" style="margin-top:13px">教官引き継ぎメモ</div>'+
   '<div class="card" style="border:1px solid #d9c67a;background:#fffdf6">'+
     '<div class="sub" style="margin-bottom:8px">次回担当する教官へ共有したい内容を残せます。</div>'+
     '<textarea id="recordHandoffMemo" rows="5" maxlength="5000" placeholder="例：前回つまずいた点、次回重点的に確認する内容">'+esc(p.handoff_memo||'')+'</textarea>'+
     '<button class="btn primary small" style="width:100%;margin-top:8px" type="button" onclick="saveTraineeHandoffMemo('+Number(p.id||0)+')">引き継ぎメモを保存</button>'+
   '</div>';

 const historyHtml=
   '<div class="section" style="margin-top:13px">受講履歴</div>'+
   (history.length?history.map(x=>{
      const result=String(x.exam_result||'').trim();
      const dt=[x.completed_at||x.confirmed_date||'',x.confirmed_time||''].filter(Boolean).join(' ');
      const isPatrolPracticalExam=isPatrolPracticalExamName(x.title||'');
      const isRetake=x.status==='retake';
      const isCompleted=x.status==='completed';
      const border=isRetake?'#e7aaa4':isCompleted?'#a9d5ba':'#d6dee8';
      const bg=isRetake?'#fff9f8':isCompleted?'#f8fffb':'#fff';
      const resultText=result?(result==='pass'?'合格':result==='fail'?'不合格':result):((isPatrolPracticalExam && isCompleted)?'合格':'');
      return '<div class="card" style="margin-top:8px;border-left:5px solid '+border+';background:'+bg+'">'+
        '<div class="between" style="align-items:flex-start;gap:8px"><div style="min-width:0;flex:1"><div class="title" style="font-size:14px">'+esc(x.title||'研修')+'</div>'+(dt?'<div class="sub" style="margin-top:4px">'+esc(dt)+'</div>':'')+'</div>'+
        '<span class="pill '+esc(x.status||'')+'">'+esc(x.status_label||x.status||'')+'</span></div>'+
        '<div style="margin-top:8px;padding-top:7px;border-top:1px solid #e5eaf0">'+
          '<div class="sub">担当教官：<b>'+esc(x.assigned_instructor||'未設定')+'</b></div>'+
          (resultText?'<div class="sub" style="margin-top:3px">試験結果：<b>'+esc(resultText)+(x.exam_score!==null&&x.exam_score!==undefined&&x.exam_score!==''?' ／ '+esc(String(x.exam_score))+'点':'')+'</b></div>':'')+
          (x.note?'<div class="sub" style="margin-top:3px">備考：'+esc(x.note)+'</div>':'')+
        '</div>'+
      '</div>';
   }).join(''):'<div class="empty">履歴はまだありません。</div>');

 const handoffHistory='<details class="card"><summary>引き継ぎメモ更新履歴（最新30件）</summary>'+((d.handoff_history||[]).map(x=>'<div style="padding:8px;border-bottom:1px solid #ddd"><b>'+esc(x.actor)+'</b><div class="sub">'+esc(new Date(x.at).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'}))+'</div><div style="white-space:pre-wrap;overflow-wrap:anywhere">'+esc(x.memo||'（メモを消去）')+'</div></div>').join('')||'<div class="empty">更新履歴なし</div>')+'</details>';
 const hpid=Number(p.id), hs=d.handoffs||[];
 const hhtml='<div class="section">教官間引き継ぎ（未確認 '+hs.filter(x=>!x.seen).length+'件）</div>'+hs.map(x=>'<div class="card" style="border-left:4px solid '+(x.important&&!x.resolved_at?'#b45309':'#aab8c7')+'"><b>'+esc(x.actor)+' / '+esc(x.training||'個別記録')+'</b><div class="sub">'+esc(new Date(x.at).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'}))+' / '+(x.seen?'確認済み':'未確認')+'</div><div>'+esc(x.level)+(x.important?' ・重要':'')+'</div><div style="white-space:pre-wrap;overflow-wrap:anywhere">'+esc(x.memo)+'</div><div class="sub">'+esc(x.readers||'確認者なし')+'</div>'+(x.resolved_at?'<div class="sub">解決済み：'+esc(x.resolved_by)+' / '+esc(x.resolved_at)+'</div>':'<button class="btn small" onclick="handoffAction320('+hpid+','+Number(x.id)+',1)">解決済みにする</button>')+(!x.seen?'<button class="btn small" onclick="handoffAction320('+hpid+','+Number(x.id)+',0)">確認済みにする</button>':'')+'</div>').join('')+'<div class="card">'+handoffForm320('record')+'<button class="btn primary" onclick="addHandoff320('+hpid+')">引き継ぎを追加</button></div>';
 view.innerHTML=summaryHtml+hhtml+attentionHtml+memoHtml+handoffHistory+historyHtml;
}

function handoffForm320(id){return '<div class="field"><label>習熟度（任意）</label><select id="hlevel_'+id+'"><option value="">未選択</option><option>良好・問題なし</option><option>一部復習が必要</option><option>重点指導が必要</option></select></div><div class="field"><label>指導項目</label>'+['無線・報告','基本操作','警察業務','判断力','コミュニケーション','規則'].map(t=>'<label style="display:inline-block;margin:4px"><input type="checkbox" name="htags_'+id+'" value="'+t+'">'+t+'</label>').join('')+'</div><textarea id="hmemo_'+id+'" rows="3" maxlength="3000" placeholder="引き継ぎ・次回確認事項"></textarea><label><input type="checkbox" id="himportant_'+id+'">重要事項</label>';}
function handoffInput320(id){const tags=[...document.querySelectorAll('input[name="htags_'+id+'"]:checked')].map(x=>x.value);return {level:document.getElementById('hlevel_'+id)?.value||'',memo:[tags.join('・'),document.getElementById('hmemo_'+id)?.value||''].filter(Boolean).join(' / '),important:!!document.getElementById('himportant_'+id)?.checked};}
async function handoffAction320(pid,hid,resolve){if(resolve&&!confirm('課題を解決済みにしますか？'))return;const r=await fetch('/api/admin/trainee-records/'+pid+'/handoff320/'+hid+'/'+(resolve?'resolve':'read'),{method:'POST',headers:auth()});if(!r.ok){alert('保存できませんでした');return}await loadTraineeRecordDetail(pid);}
async function addHandoff320(pid){const r=await fetch('/api/admin/trainee-records/'+pid+'/handoff320',{method:'POST',headers:auth(),body:JSON.stringify(handoffInput320('record'))});if(!r.ok){alert('保存できませんでした。入力内容を確認してください');return}await loadTraineeRecordDetail(pid);}
async function saveTraineeHandoffMemo(id){
 const memo=String(document.getElementById('recordHandoffMemo')?.value||'').trim();
 const r=await fetch('/api/admin/trainee-records/'+Number(id)+'/handoff',{method:'PATCH',headers:auth(),body:JSON.stringify({memo})});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'引き継ぎメモを保存できませんでした');return}
 alert('引き継ぎメモを保存しました');
 await loadTraineeRecordDetail(Number(id));
}
function formatCalendarYmd(y,m,d){return String(y)+'-'+String(m+1).padStart(2,'0')+'-'+String(d).padStart(2,'0')}
function calendarMonthKey(){return calendarMonthCursor.getFullYear()+'-'+String(calendarMonthCursor.getMonth()+1).padStart(2,'0')}
async function loadInstructorCalendar(){
 const view=document.getElementById('instructorCalendarView'),label=document.getElementById('calendarMonthLabel'),filter=document.getElementById('calendarInstructorFilter'),detail=document.getElementById('calendarDayDetail');
 if(!view||!label||!filter)return;
 const month=calendarMonthKey();label.textContent=calendarMonthCursor.getFullYear()+'年 '+(calendarMonthCursor.getMonth()+1)+'月';
 view.innerHTML='<div class="empty">カレンダーを読み込んでいます...</div>';
 if(detail){detail.style.display='none';detail.innerHTML='';}
 const r=await fetch('/api/admin/instructor-calendar?month='+encodeURIComponent(month),{headers:auth(),cache:'no-store'});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){view.innerHTML='<div class="notice error">'+esc(d.error||'カレンダーを取得できませんでした')+'</div>';return}
 const current=filter.value,instructors=Array.isArray(d.instructors)?d.instructors:[],items=Array.isArray(d.items)?d.items:[];
 filter.innerHTML='<option value="">全教官</option>'+instructors.map(x=>'<option value="'+esc(x.name)+'">'+esc(x.name)+'［'+esc(x.instructor_rank||'教官')+'］</option>').join('');
 if(current&&instructors.some(x=>x.name===current))filter.value=current;

 window.__calendarItems=items;
 window.__calendarSelectedInstructor=filter.value||'';

 const first=new Date(calendarMonthCursor.getFullYear(),calendarMonthCursor.getMonth(),1),
       last=new Date(calendarMonthCursor.getFullYear(),calendarMonthCursor.getMonth()+1,0),
       startWeek=first.getDay(),
       today=new Date(),
       todayYmd=formatCalendarYmd(today.getFullYear(),today.getMonth(),today.getDate());

 let html='<div style="display:grid;grid-template-columns:repeat(7,1fr);gap:5px;margin-top:10px">';
 ['日','月','火','水','木','金','土'].forEach(w=>html+='<div style="text-align:center;font-weight:900;font-size:11px;padding-bottom:2px">'+w+'</div>');
 for(let i=0;i<startWeek;i++)html+='<div></div>';

 for(let day=1;day<=last.getDate();day++){
   const ymd=formatCalendarYmd(first.getFullYear(),first.getMonth(),day),
         selected=filter.value,
         dayItems=items.filter(x=>x.date===ymd&&(!selected||x.instructor_name===selected)),
         free=dayItems.filter(x=>x.type==='availability').length,
         off=dayItems.filter(x=>x.type==='off').length,
         reserved=dayItems.filter(x=>x.type==='reservation').length,
         isToday=ymd===todayYmd;

   const badgeParts=[];
   if(free)badgeParts.push('<div style="font-size:9px;font-weight:900;margin-top:3px;padding:2px 4px;border-radius:6px;background:#eaf8ef">空き '+free+'</div>');
   if(off)badgeParts.push('<div style="font-size:9px;font-weight:900;margin-top:3px;padding:2px 4px;border-radius:6px;background:#f3f3f3">休み '+off+'</div>');
   if(reserved)badgeParts.push('<div style="font-size:9px;font-weight:900;margin-top:3px;padding:2px 4px;border-radius:6px;background:#eaf1ff">予約 '+reserved+'</div>');

   html+='<button type="button" onclick="showCalendarDayDetail(\''+ymd+'\')" style="appearance:none;text-align:left;min-height:88px;border:'+(isToday?'2px solid #d7ad45':'1px solid #ead0cd')+';border-radius:8px;padding:5px;background:#fff;cursor:pointer">'+
     '<div style="font-weight:1000;font-size:11px">'+day+(isToday?' <span style="font-size:8px">今日</span>':'')+'</div>'+
     (badgeParts.length?badgeParts.join(''):'<div style="font-size:9px;color:#9aa3ad;margin-top:6px">予定なし</div>')+
   '</button>';
 }
 html+='</div><div class="sub" style="margin-top:8px">日付をタップすると、その日の予定詳細を確認できます。</div>';
 view.innerHTML=html;
}

function showCalendarDayDetail(ymd){
 const detail=document.getElementById('calendarDayDetail');
 if(!detail)return;
 const items=Array.isArray(window.__calendarItems)?window.__calendarItems:[],
       selected=String(window.__calendarSelectedInstructor||''),
       dayItems=items.filter(x=>x.date===ymd&&(!selected||x.instructor_name===selected));

 const d=new Date(ymd+'T00:00:00');
 const weekdays=['日','月','火','水','木','金','土'];
 const title=(d.getMonth()+1)+'月'+d.getDate()+'日（'+weekdays[d.getDay()]+'）の予定';

 const order={reservation:1,availability:2,off:3};
 dayItems.sort((a,b)=>(order[a.type]||9)-(order[b.type]||9)||String(a.time||'').localeCompare(String(b.time||''))||String(a.instructor_name||'').localeCompare(String(b.instructor_name||''),'ja'));

 let body='';
 if(!dayItems.length){
   body='<div class="empty" style="margin-top:8px">この日の予定はありません。</div>';
 }else{
   body=dayItems.map(x=>{
     const type=x.type==='reservation'?'予約済み':x.type==='off'?'休み・対応不可':'空き時間';
     const bg=x.type==='reservation'?'#eaf1ff':x.type==='off'?'#f3f3f3':'#eaf8ef';
     const icon=x.type==='reservation'?'📘':x.type==='off'?'⛔':'🟢';
     return '<div style="margin-top:8px;padding:10px;border:1px solid #e5d7d4;border-radius:10px;background:#fff">'+
       '<div class="between"><div style="font-weight:1000">'+esc(x.instructor_name||'教官')+'</div><span style="font-size:10px;font-weight:900;padding:3px 7px;border-radius:999px;background:'+bg+'">'+icon+' '+type+'</span></div>'+
       (x.time?'<div class="sub" style="margin-top:5px">時間：<b>'+esc(x.time)+'</b></div>':'')+
       (x.title?'<div class="sub" style="margin-top:3px">研修：'+esc(x.title)+'</div>':'')+
       (x.note?'<div class="sub" style="margin-top:3px">備考：'+esc(x.note)+'</div>':'')+
     '</div>';
   }).join('');
 }
 detail.innerHTML='<div class="between"><div class="title" style="font-size:16px">'+esc(title)+'</div><button class="btn small" type="button" onclick="document.getElementById(\'calendarDayDetail\').style.display=\'none\'">閉じる</button></div>'+body;
 detail.style.display='block';
 setTimeout(()=>detail.scrollIntoView({behavior:'smooth',block:'start'}),30);
}

async function loadTrainees(){
 const [r,optR]=await Promise.all([
   fetch('/api/admin/trainees',{headers:auth(),cache:'no-store'}),
   fetch('/api/admin/training-start-options',{headers:auth(),cache:'no-store'})
 ]);
 if(r.status===401 || optR.status===401)return logout();
 traineeRows=await r.json().catch(()=>[]);
 traineeStartOptions=optR.ok?await optR.json().catch(()=>[]):[];
 renderTrainees();
}

function renderAdminTrainingDeadline(cycle){
 const c=cycle||{};
 if(c.all_completed){
   return '<div class="adminDeadlineLine done">期限：全研修修了</div>';
 }
 if(!c.started){
   return '<div class="adminDeadlineLine">期限：開始前（開始後30日）</div>';
 }
 const start=String(c.start_date||'').replaceAll('-','/');
 const deadline=String(c.deadline_date||'').replaceAll('-','/');
 const left=Number(c.days_remaining);
 const ext=Number(c.extension_days||0);
 const extText=ext>0?' ｜ 救済延長 +'+ext+'日':'';

 if(c.expired || (Number.isFinite(left) && left<0)){
   return '<div class="adminDeadlineLine expired">開始 '+esc(start)+' ｜ 期限 '+esc(deadline)+extText+' ｜ 期限超過・リセット対象</div>';
 }
 const urgent=Number.isFinite(left) && left<=7;
 return '<div class="adminDeadlineLine '+(urgent?'urgent':'')+'">開始 '+esc(start)+' ｜ 期限 '+esc(deadline)+extText+' ｜ 残り '+(Number.isFinite(left)?Math.max(0,left):'-')+'日</div>';
}

function compactDeadlineHtml(cycle){
 const c=cycle||{};
 if(c.all_completed)return '<span class="traineeCompactDeadline done">修了</span>';
 if(!c.started)return '<span class="traineeCompactDeadline">開始前</span>';
 const left=Number(c.days_remaining);
 if(c.expired || (Number.isFinite(left) && left<=0)){
   return '<span class="traineeCompactDeadline expired">'+(left===0&&!c.expired?'期限到達':'期限超過')+'</span>';
 }
 return '<span class="traineeCompactDeadline '+(Number.isFinite(left)&&left<=7?'urgent':'')+'">残り '+(Number.isFinite(left)?Math.max(0,left):'-')+'日</span>';
}

function traineeState168(x){
 if(x.retired_at)return "retired";
 const c=x.training_cycle||{}; if(x.all_completed||c.all_completed)return 'done';
 if(c.expired||(c.started&&c.days_remaining!=null&&Number(c.days_remaining)<=0))return 'expired';
 if(c.started&&c.days_remaining!=null&&Number(c.days_remaining)<=7)return 'urgent'; return 'active';
}
function renderTrainees(){
 const counts=document.getElementById('traineeCounts168');
 if(counts)counts.innerHTML=[['active','研修中'],['urgent','期限間近'],['expired','期限到達'],['retired','退職済み']].map(([k,l])=>'<div class="'+k+'"><b>'+traineeRows.filter(x=>traineeState168(x)===k).length+'</b><span>'+l+'</span></div>').join('');
 const filter=document.getElementById('traineeFilter168')?.value||'all';
 const sort=document.getElementById('traineeSort168')?.value||'deadline';
 const q=(document.getElementById('traineeSearch')?.value||'').trim().toLowerCase();
 let rows=traineeRows.filter(x=>!q||[x.player_name,x.login_name,x.discord_id,x.affiliation].some(v=>String(v||'').toLowerCase().includes(q)));
 if(traineeDashboardFilter==='completed')rows=rows.filter(x=>!!x.all_completed);
 else if(traineeDashboardFilter==='inProgress')rows=rows.filter(x=>!x.all_completed);
 else if(traineeDashboardFilter==='retake')rows=rows.filter(x=>Number(x.retake||0)>0);
 else if(traineeDashboardFilter==='orientationPending')rows=rows.filter(x=>!x.orientation_completed);

 if(filter==='employed')rows=rows.filter(x=>!x.retired_at);else if(filter!=='all')rows=rows.filter(x=>traineeState168(x)===filter);
 // 期限が近い順に自動整列。
 rows.sort((a,b)=>{
   if(sort==='progress')return Number(b.progress_percent||0)-Number(a.progress_percent||0);
   if(sort==='created')return String(b.created_at||'').localeCompare(String(a.created_at||''));
   const ac=a.training_cycle||{}, bc=b.training_cycle||{};
   const group=c=>{
     if(c.expired)return 0;
     if(c.started && !c.all_completed)return 1;
     if(!c.started && !c.all_completed)return 2;
     if(c.all_completed)return 3;
     return 4;
   };
   const ag=group(ac), bg=group(bc);
   if(ag!==bg)return ag-bg;
   if(ag===1){
     const ad=Number.isFinite(Number(ac.days_remaining))?Number(ac.days_remaining):99999;
     const bd=Number.isFinite(Number(bc.days_remaining))?Number(bc.days_remaining):99999;
     if(ad!==bd)return ad-bd;
   }
   return String(a.player_name||'').localeCompare(String(b.player_name||''),'ja');
 });

 updateTraineeFilterBar();

 const e=document.getElementById('traineeList');
 if(!rows.length){
   e.innerHTML='<div class="empty">該当する研修生はいません。</div>';
   return;
 }

 e.innerHTML=rows.map(x=>{
   const done=Number(x.progress_completed||0);
   const total=Number(x.progress_total||0);
   const pct=Number(x.progress_percent||0);
   const next=x.current_training||'全研修修了';

   return '<div class="card traineeCard">'+
     '<div class="traineeCompactHead">'+
       '<div class="traineeCompactAvatar">'+esc((x.player_name||'?').slice(0,1))+'</div>'+
       '<div style="min-width:0">'+
         '<div class="traineeCompactName">'+esc(x.player_name||'名前未登録')+'</div>'+
         '<div class="traineeCompactId">'+(x.retired_at?'退職済み':'在籍中')+'</div>'+
       '</div>'+
       '<div class="traineeCompactProgress"><b>'+done+'/'+total+'</b><span class="traineeCompactPct">'+pct+'%</span></div>'+
     '</div>'+
     '<div class="traineeCompactSub">'+
       '<div class="traineeCompactNext"><small>次回受講研修</small>'+esc(next)+'</div>'+
       compactDeadlineHtml(x.training_cycle)+
     '</div>'+
     '<div class="bar traineeCompactBar"><div class="fill" style="width:'+pct+'%"></div></div>'+
     '<div class="traineeCompactStatuses">'+
       '<span>承認 '+Number(x.pending||0)+'</span>'+
       '<span>予約 '+Number(x.reserved||0)+'</span>'+
       '<span>再 '+Number(x.retake||0)+'</span>'+
       '<span>欠 '+Number(x.absent||0)+'</span>'+
       '<span>オリエン '+(x.orientation_completed?'済':'未')+'</span>'+
     '</div>'+
     '<details class="traineeAdminDetails traineeCompactDetails">'+
       '<summary>詳細・管理</summary>'+
       '<div class="traineeAdminDetailsBody traineeCompactDetailsBody">'+
         '<div class="sub">Discord ID：'+esc(x.discord_id||x.login_name||'-')+'</div>'+(x.retired_at?'<div class="notice">退職日時：'+esc(x.retired_at)+' / 処理者：'+esc(x.retired_by)+' / 理由：'+esc(x.retired_reason)+'</div>':'')+(currentAdminRole==='owner'?'<button class="btn small '+(x.retired_at?'primary':'danger')+'" data-retire-id="'+x.id+'" data-retired="'+(x.retired_at?'1':'0')+'">'+(x.retired_at?'復職処理':'退職処理')+'</button>':'')+
         '<div class="orientationActionCard '+(x.orientation_completed?'done':'')+'">'+
           '<div class="orientationActionHead">'+
             '<div class="orientationActionTitle">オリエンテーション</div>'+
             '<span class="orientationState">'+(x.orientation_completed?'✅ 完了':'⚠️ 未完了')+'</span>'+
           '</div>'+
           (x.orientation_completed
             ? '<div class="orientationHelp">この研修生はオリエンテーション完了済みです。誤登録の場合のみ下のボタンから未完了へ戻してください。</div>'+
               '<button class="btn small danger orientationResetBtn" data-id="'+x.id+'">オリエンを未完了に戻す</button>'
             : '<div class="orientationHelp">① 担当教官を選択 → ② 「オリエンを完了にする」を押してください。</div>'+
               '<select class="orientationInstructorSelect" data-id="'+x.id+'" style="margin-top:7px"><option value="">① 担当教官を選択...</option>'+
                 instructorRows.map(i=>'<option value="'+esc(i.name)+'">'+esc(i.name)+'</option>').join('')+
               '</select>'+
               '<button class="btn primary orientationMainBtn orientationCompleteBtn" data-id="'+x.id+'">✅ ② オリエンを完了にする</button>'
           )+
         '</div>'+
         (x.all_completed?
           '<div style="margin-top:5px;padding:7px;border:1px solid #d7ad45;border-radius:9px;background:#fff9df;font-size:9px;font-weight:1000">🏅 全研修修了 '+esc(String(x.all_completed_at||'').replaceAll('-','/'))+'</div>'
           :'')+
         ((!x.all_completed && x.training_cycle?.started)?
           '<div style="margin-top:7px;padding:8px;border:1px solid #e0b954;border-radius:10px;background:#fffaf0">'+
             '<div style="font-size:10px;font-weight:1000;color:#8b6715">🛟 救済措置・研修期限延長</div>'+
             '<div class="sub" style="margin-top:3px">現在の期限：'+esc(String(x.training_cycle.deadline_date||'').replaceAll('-','/'))+(Number(x.training_cycle.extension_days||0)>0?'（延長合計 +'+Number(x.training_cycle.extension_days||0)+'日）':'')+'</div>'+
             '<button class="btn small primary extendTrainingDeadlineBtn" data-id="'+x.id+'" data-name="'+encodeURIComponent(x.player_name||'研修生')+'" style="width:100%;margin-top:6px">🛟 研修期限を延長</button>'+
           '</div>'
           :'')+
         '<div class="transferStartBox">'+
           '<div class="transferStartTitle" style="font-size:10px">途中参加・開始研修</div>'+
           '<div class="transferStartGrid">'+
             '<select class="traineeStartSelect" data-id="'+x.id+'">'+
               '<option value="">この研修から開始...</option>'+
               traineeStartOptions.map(o=>'<option value="'+Number(o.training_id)+'" '+(Number(x.current_training_id)===Number(o.training_id)?'selected':'')+'>'+esc(o.title||'研修')+'</option>').join('')+
             '</select>'+
             '<input class="traineeRecognitionDate" data-id="'+x.id+'" type="date" aria-label="既修了認定日">'+
           '</div>'+
           '<select class="traineeRecognitionInstructor" data-id="'+x.id+'" style="margin-top:5px"><option value="">認定担当教官...</option>'+
             instructorRows.map(i=>'<option value="'+esc(i.name)+'">'+esc(i.name)+'</option>').join('')+
           '</select>'+
           '<button class="btn small primary transferStartBtn setTraineeStartBtn" data-id="'+x.id+'" style="margin-top:5px">開始研修を設定</button>'+
         '</div>'+
         '<div style="margin-top:5px">'+
           '<textarea class="traineeAdminMemo" data-id="'+x.id+'" rows="2" maxlength="5000" placeholder="管理メモ">'+esc(x.admin_memo||'')+'</textarea>'+
           '<button class="btn small saveTraineeMemoBtn" data-id="'+x.id+'" style="margin-top:5px">メモ保存</button>'+
         '</div>'+
         '<div class="traineeAdminActions" style="margin-top:5px">'+
           '<button class="btn small traineeProgressBtn" data-discord="'+encodeURIComponent(x.discord_id||x.login_name||x.player_name)+'">進捗</button>'+
           '<button class="btn small traineeOpenBtn" data-discord="'+encodeURIComponent(x.discord_id||x.login_name||x.player_name)+'">履歴</button>'+
         '</div>'+
         '<div style="margin-top:7px;padding-top:7px;border-top:1px solid #ead0cd;text-align:right">'+
           '<button class="btn small danger traineeDeleteBtn" data-id="'+x.id+'" data-name="'+encodeURIComponent(x.player_name||'研修生')+'">研修生を削除</button>'+
         '</div>'+
       '</div>'+
     '</details>'+
   '</div>';
 }).join('');

 document.querySelectorAll('[data-retire-id]').forEach(btn=>btn.addEventListener('click',async()=>{const restore=btn.dataset.retired==='1';const reason=prompt(restore?'復職理由を入力してください':'退職理由を入力してください');if(!reason||!reason.trim()||!confirm(restore?'復職しますか？':'退職処理を実行し、未消化予約を取り消しますか？'))return;btn.disabled=true;try{const r=await fetch('/api/admin/trainees/'+Number(btn.dataset.retireId)+'/employment',{method:'POST',headers:auth(),body:JSON.stringify({restore,reason})});const d=await r.json();if(!r.ok)throw Error(d.error||'処理失敗');await loadTrainees()}catch(e){alert(e.message);btn.disabled=false}}));
 document.querySelectorAll('.traineeProgressBtn').forEach(btn=>btn.addEventListener('click',()=>openAdminProgress(decodeURIComponent(btn.dataset.discord))));
 document.querySelectorAll('.traineeOpenBtn').forEach(btn=>btn.addEventListener('click',()=>openTraineeDetail(decodeURIComponent(btn.dataset.discord))));
 document.querySelectorAll('.orientationCompleteBtn').forEach(btn=>btn.addEventListener('click',()=>setOrientationStatus(Number(btn.dataset.id),true)));
 document.querySelectorAll('.orientationResetBtn').forEach(btn=>btn.addEventListener('click',()=>setOrientationStatus(Number(btn.dataset.id),false)));
 document.querySelectorAll('.saveTraineeMemoBtn').forEach(btn=>btn.addEventListener('click',()=>saveTraineeMemo(Number(btn.dataset.id))));
 document.querySelectorAll('.setTraineeStartBtn').forEach(btn=>btn.addEventListener('click',()=>setTraineeStartTraining(Number(btn.dataset.id))));
 document.querySelectorAll('.extendTrainingDeadlineBtn').forEach(btn=>btn.addEventListener('click',()=>extendTrainingDeadline(Number(btn.dataset.id),decodeURIComponent(btn.dataset.name))));
 document.querySelectorAll('.traineeDeleteBtn').forEach(btn=>btn.addEventListener('click',()=>deleteTrainee(Number(btn.dataset.id),decodeURIComponent(btn.dataset.name))));
}

async function extendTrainingDeadline(id,name){
 const raw=prompt((name||'研修生')+' の研修期限を何日延長しますか？\n\n救済措置として現在の期限に日数を追加します。\n1〜60日で入力してください。\nDiscord通知は送信されません。','7');
 if(raw===null)return;
 const days=Number(String(raw).trim());
 if(!Number.isInteger(days)||days<1||days>60){alert('1〜60の整数で入力してください。');return;}
 if(!confirm((name||'研修生')+' の研修期限を +'+days+'日 延長しますか？\n\n自動リセット期限も同じだけ延長されます。\nDiscord通知は送信されません。'))return;
 const r=await fetch('/api/admin/trainees/'+id+'/extend-training-deadline',{
   method:'POST',headers:auth(),body:JSON.stringify({days})
 });
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'研修期限を延長できませんでした');return;}
 alert('研修期限を +'+days+'日 延長しました。\n新しい期限：'+String(d.deadline_date||'')+'\n延長合計：+'+Number(d.extension_days||0)+'日\n\nDiscord通知は送信していません。');
 await loadTrainees();
 await loadAdmin();
}

async function setTraineeStartTraining(id){
 const select=document.querySelector('.traineeStartSelect[data-id="'+id+'"]');
 const dateEl=document.querySelector('.traineeRecognitionDate[data-id="'+id+'"]');
 const instructorEl=document.querySelector('.traineeRecognitionInstructor[data-id="'+id+'"]');
 const start_training_id=Number(select?.value||0);
 const recognition_date=String(dateEl?.value||'');
 const recognition_instructor=String(instructorEl?.value||'').trim();

 if(!start_training_id){alert('開始する研修を選択してください。');return}
 if(!recognition_instructor){alert('認定担当教官を選択してください。');return}

 const title=select?.options?.[select.selectedIndex]?.textContent||'選択した研修';
 if(!confirm(
   '「'+title+'」から開始に設定しますか？\n\n'+
   'この研修より前の未修了項目を「既修了認定」にします。\n'+
   '認定担当教官：'+recognition_instructor+'\n'+
   '通常の受講履歴は削除しません。\n'+
   '本人へのDiscord DMは送信しません。'
 ))return;

 const r=await fetch('/api/admin/trainees/'+id+'/start-training',{
   method:'POST',
   headers:auth(),
   body:JSON.stringify({start_training_id,recognition_date,recognition_instructor})
 });
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'開始研修を設定できませんでした');return}

 alert('開始研修を設定しました。\n認定担当教官：'+recognition_instructor+'\n既修了認定：'+Number(d.recognized||0)+'件');
 await loadTrainees();
 await loadAdmin();
}

async function saveTraineeMemo(id){
 const el=document.querySelector('.traineeAdminMemo[data-id="'+id+'"]');
 const memo=(el?.value||'').trim();
 const r=await fetch('/api/admin/trainees/'+id+'/memo',{method:'PUT',headers:auth(),body:JSON.stringify({memo})});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'管理メモを保存できませんでした');return}
 alert('管理メモを保存しました');
}

async function setOrientationStatus(id,completed){
 const instructorEl=document.querySelector('.orientationInstructorSelect[data-id="'+id+'"]');
 const assigned_instructor=String(instructorEl?.value||'').trim();

 if(completed && !assigned_instructor){
   alert('先に担当教官を選択してください。\n\n① 担当教官を選択\n② 「オリエンを完了にする」を押す');
   instructorEl?.focus();
   return;
 }

 const confirmText=completed
   ? 'この研修生のオリエンテーションを完了にしますか？\n\n担当教官：'+assigned_instructor+'\n\n完了後、研修の30日期限が開始されます。'
   : 'この研修生のオリエンテーションを未完了に戻しますか？\n\n進捗・期限が再計算されます。';

 if(!confirm(confirmText))return;

 const r=await fetch('/api/admin/trainees/'+id+'/orientation',{
   method:'POST',
   headers:auth(),
   body:JSON.stringify({completed,assigned_instructor})
 });
 const d=await r.json().catch(()=>({}));
 if(!r.ok){
   alert(d.error||'オリエンテーション状態を変更できませんでした');
   return;
 }

 alert(completed
   ? '✅ オリエンテーションを完了にしました。\n担当教官：'+assigned_instructor
   : 'オリエンテーションを未完了に戻しました。');

 await loadTrainees();
 await loadAdmin();
}

async function deleteTrainee(id,name){
 if(!confirm(name+' を完全に削除しますか？\nアカウントと全申請・受講履歴が削除されます。'))return;
 const r=await fetch('/api/admin/trainees/'+id,{method:'DELETE',headers:auth()});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'研修生を削除できませんでした');return}
 await loadTrainees();
 await loadAdmin();
}
function adminProgressStamp(x,discord){
 const status=String(x.status||'');
 if(status!=="completed"){
   return '<div class="adminProgressPending">未</div>';
 }
 const date=String(x.completed_at||x.confirmed_date||'').replaceAll('-','/');
 const instructor=String(x.assigned_instructor||'担当教官');
 const recognized=String(x.note||'')==='途中参加による既修了認定' || instructor==='既修了認定';
 const reservationId=Number(x.reservation_id||0);
 const revokeBtn=reservationId
   ?'<button type="button" class="progressUndoBtn" data-reservation-id="'+reservationId+'" data-discord="'+esc(String(discord||''))+'" data-training-title="'+esc(x.title||'研修')+'" '+
     'style="margin-top:5px;padding:6px 8px;border:1px solid #d98179;border-radius:7px;background:#fff;color:#a62a20;font-size:9px;font-weight:900;white-space:nowrap;position:relative;z-index:50;touch-action:manipulation;-webkit-tap-highlight-color:rgba(165,45,40,.12)">この学科だけ取り消す</button>'
   :'';
 return '<div class="adminProgressStamp"><b>'+(recognized?'既修了':'修了印')+'</b><span>'+esc((recognized?'認定':instructor).slice(0,12))+'</span><span>承認</span></div>'+
        '<div class="adminProgressDate">'+esc(date||(recognized?'認定日未入力':'日付未記録'))+'</div>'+
        '<div class="adminProgressInstructor">'+esc(instructor)+'</div>'+
        revokeBtn;
}

async function undoProgressCompletion(id,discord,trainingTitle='研修'){
 if(!id)return;
 const title=String(trainingTitle||'研修');
 if(!confirm(
   '「'+title+'」だけ修了を取り消しますか？\n\n'+
   'この学科だけを未修了へ戻します。\n'+
   '研修生側からこの研修を再申請できるようになります。\n'+
   'ほかの学科・実技・試験の修了状態は変更しません。\n'+
   '進捗は自動で再計算されます。\n'+
   '本人へのDiscord DMは送信しません。'
 ))return;

 const r=await fetch('/api/admin/reservations/'+id+'/undo-completed',{
   method:'POST',
   headers:auth()
 });
 const d=await r.json().catch(()=>({}));
 if(!r.ok){
   alert(d.error||'修了を取り消せませんでした');
   return;
 }

 alert('「'+title+'」の修了を取り消しました。');
 await openAdminProgress(discord);
 await loadReservationControl();
 await loadAdmin();

 if(document.getElementById('traineeSection')?.style.display!=='none'){
   await loadTrainees();
 }
}

// v2.49: iPhone/Safari で inline onclick が反応しない場合に備え、
// document 委譲で click / touchend の両方を確実に処理する。
let progressUndoTouchLock=0;
async function handleProgressUndoButton(btn){
 if(!btn || btn.disabled)return;
 const id=Number(btn.dataset.reservationId||0);
 const discord=String(btn.dataset.discord||'');
 const trainingTitle=String(btn.dataset.trainingTitle||'研修');
 if(!id)return;
 btn.disabled=true;
 try{
   await undoProgressCompletion(id,discord,trainingTitle);
 }finally{
   btn.disabled=false;
 }
}
document.addEventListener('click',e=>{
 const btn=e.target?.closest?.('.progressUndoBtn, .progressUndoListBtn');
 if(!btn)return;
 e.preventDefault();
 e.stopPropagation();
 if(Date.now()-progressUndoTouchLock<700)return;
 handleProgressUndoButton(btn);
},true);
document.addEventListener('touchend',e=>{
 const btn=e.target?.closest?.('.progressUndoBtn, .progressUndoListBtn');
 if(!btn)return;
 e.preventDefault();
 e.stopPropagation();
 progressUndoTouchLock=Date.now();
 handleProgressUndoButton(btn);
},{capture:true,passive:false});


async function completeOneProgressTraining(btn){
 if(!btn || btn.disabled)return;
 const trainingId=Number(btn.dataset.trainingId||0);
 const reservationId=Number(btn.dataset.reservationId||0);
 const discord=String(btn.dataset.discord||'');
 const title=String(btn.dataset.trainingTitle||'研修');
 const instructor=document.getElementById('progressCompleteInstructor_'+trainingId)?.value||'';
 const completedDate=document.getElementById('progressCompleteDate_'+trainingId)?.value||'';

 if(!instructor){alert('担当教官を選択してください。');return}
 if(!completedDate){alert('受講日を選択してください。');return}

 if(!confirm(
   '「'+title+'」だけ受講済みにしますか？\n\n'+
   '担当教官：'+instructor+'\n'+
   '受講日：'+completedDate+'\n\n'+
   'この研修だけ修了として登録します。\n'+
   'ほかの未修了項目は変更しません。\n'+
   '本人へのDiscord DMは送信しません。'
 ))return;

 btn.disabled=true;
 const original=btn.textContent;
 btn.textContent='登録中...';
 try{
   const r=await fetch('/api/admin/trainee-progress/complete-one',{
     method:'POST',
     headers:auth(),
     body:JSON.stringify({
       discord_id:discord,
       training_id:trainingId,
       reservation_id:reservationId,
       assigned_instructor:instructor,
       completed_date:completedDate
     })
   });
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     alert(d.error||'受講済みにできませんでした');
     return;
   }
   alert('「'+title+'」を受講済みにしました。');
   await openAdminProgress(discord);
   await loadReservationControl();
   await loadAdmin();
   if(document.getElementById('traineeSection')?.style.display!=='none'){
     await loadTrainees();
   }
 }finally{
   btn.disabled=false;
   btn.textContent=original;
 }
}

document.addEventListener('click',e=>{
 const btn=e.target?.closest?.('.progressCompleteBtn');
 if(!btn)return;
 e.preventDefault();
 e.stopPropagation();
 completeOneProgressTraining(btn);
},true);


function adminProgressResult(x){
 const result=String(x.exam_result||'');
 const score=(x.exam_score===null||x.exam_score===undefined)?'':String(x.exam_score);
 if(!result && score==='')return '';
 const label=result==='pass'?'合格':result==='fail'?'不合格':'';
 return '<div class="adminProgressResult '+(result==='pass'?'pass':result==='fail'?'fail':'')+'">'+
   (label?'判定：'+label:'')+
   (score!==''?((label?' ／ ':'')+'得点：'+esc(score)+'点'):'')+
 '</div>';
}

async function openAdminProgress(discord){
 const modal=document.getElementById('adminProgressModal');
 const body=document.getElementById('adminProgressBody');
 modal.classList.add('open');
 const card=modal.querySelector('.modalCard');
 if(card)card.scrollTop=0;
 body.innerHTML='<div class="empty">読み込み中...</div>';

 try{
   const r=await fetch('/api/admin/trainee-progress?discord_id='+encodeURIComponent(discord),{
     headers:auth(),
     cache:'no-store'
   });
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     body.innerHTML='<div class="notice error">'+esc(d.error||'研修進捗表を取得できませんでした')+'</div>';
     return;
   }

   const rows=Array.isArray(d.programs)?d.programs:[];
   if(!rows.length){
     body.innerHTML='<div class="empty">研修プログラムがありません。</div>';
     return;
   }

   const profile=d.profile||{};
   const summary=
     '<div class="adminProgressSummary">'+
       '<div class="name">'+esc(profile.player_name||'研修生')+'</div>'+
       '<div class="subrow">'+esc([profile.affiliation,profile.rank].filter(Boolean).join(' / ')||'所属・階級 未登録')+'</div>'+
       '<div class="subrow">進捗：'+Number(d.completed||0)+' / '+Number(d.total||0)+' 修了'+
         (d.all_completed?'　🏅 全研修修了 '+esc(String(d.all_completed_at||'').replaceAll('-','/')):'')+
       '</div>'+
     '</div>';

   const completedRows=rows.filter(x=>String(x.status||'')==='completed' && Number(x.reservation_id||0)>0);
   const revokePanel=completedRows.length
     ?'<div class="adminProgressRevokePanel">'+
        '<div class="adminProgressRevokeTitle">修了取消</div>'+
        '<div class="adminProgressRevokeHelp">取り消したい学科だけ選べます。ほかの修了済み項目には影響しません。</div>'+
        completedRows.map(x=>
          '<button type="button" class="progressUndoListBtn" data-reservation-id="'+Number(x.reservation_id||0)+'" data-discord="'+esc(String(discord||''))+'" data-training-title="'+esc(x.title||'研修')+'">'+
            '<span>'+esc(x.title||'研修')+'</span><b>この学科だけ取り消す</b>'+
          '</button>'
        ).join('')+
       '</div>'
     :'';

   if(!instructorRows.length){
     try{
       const ir=await fetch('/api/admin/instructors',{headers:auth(),cache:'no-store'});
       const id=await ir.json().catch(()=>[]);
       if(ir.ok && Array.isArray(id))instructorRows=id;
     }catch(_){}
   }
   const todayJst=new Intl.DateTimeFormat('en-CA',{
     timeZone:'Asia/Tokyo',year:'numeric',month:'2-digit',day:'2-digit'
   }).format(new Date());

   const incompleteRows=rows.filter(x=>String(x.status||'')!=='completed');
   const completePanel=incompleteRows.length
     ?'<div class="adminProgressCompletePanel">'+
        '<div class="adminProgressCompleteTitle">個別で受講済みにする</div>'+
        '<div class="adminProgressCompleteHelp">対象の研修だけ受講済みにできます。担当教官と受講日を選んでください。</div>'+
        incompleteRows.map(x=>{
          const tid=Number(x.training_id||0);
          const rid=Number(x.reservation_id||0);
          const options='<option value="">担当教官を選択</option>'+
            instructorRows.map(i=>'<option value="'+esc(i.name||'')+'">'+esc(i.name||'')+'</option>').join('');
          return '<div class="progressCompleteRow">'+
            '<div class="progressCompleteName">'+esc(x.title||'研修')+'</div>'+
            '<select class="progressCompleteInstructor" id="progressCompleteInstructor_'+tid+'">'+options+'</select>'+
            '<input class="progressCompleteDate" id="progressCompleteDate_'+tid+'" type="date" value="'+esc(todayJst)+'">'+
            '<button type="button" class="progressCompleteBtn" data-training-id="'+tid+'" data-reservation-id="'+rid+'" data-discord="'+esc(String(discord||''))+'" data-training-title="'+esc(x.title||'研修')+'">この研修だけ受講済みにする</button>'+
          '</div>';
        }).join('')+
       '</div>'
     :'';

   const groups=[];
   for(let i=0;i<rows.length;i+=4)groups.push(rows.slice(i,i+4));

   let ledger='';
   groups.forEach((group,index)=>{
     const from=index*4+1;
     const to=Math.min(from+group.length-1,rows.length);
     ledger+=
       '<div class="adminProgressSection">'+
         '<div class="adminProgressSectionTitle">研修 '+from+'〜'+to+'</div>'+
         '<div class="adminProgressLedger">'+
           '<table class="adminProgressTable">'+
             '<tr><th>月日<br>修了印</th>'+
               group.map(x=>'<td>'+adminProgressStamp(x,discord)+'</td>').join('')+
             '</tr>'+
             '<tr><th>研修項目名</th>'+
               group.map(x=>'<td><div class="adminProgressItem">'+esc(x.title||'研修')+'</div>'+adminProgressResult(x)+'</td>').join('')+
             '</tr>'+
           '</table>'+
         '</div>'+
         '<div class="adminProgressSwipe">← 横にスワイプして確認 →</div>'+
       '</div>';
   });

   body.innerHTML=summary+revokePanel+completePanel+ledger;
 }catch(_){
   body.innerHTML='<div class="notice error">研修進捗表を取得できませんでした。再読み込みしてください。</div>';
 }
}
function closeAdminProgress(){
 document.getElementById('adminProgressModal')?.classList.remove('open');
}

async function openTraineeDetail(discord){
 const modal=document.getElementById('traineeModal');
 const detail=document.getElementById('traineeDetail');
 modal.classList.add('open');
 detail.innerHTML='<div class="empty">読み込み中...</div>';
 try{
   const r=await fetch('/api/admin/trainee-history?discord_id='+encodeURIComponent(discord),{headers:auth(),cache:'no-store'});
   const text=await r.text();
   let d={};
   try{d=text?JSON.parse(text):{}}catch(_){d={error:'研修履歴データを読み取れませんでした'};}
   if(!r.ok){
     detail.innerHTML='<div class="notice error">'+esc(d.error||('取得できませんでした（HTTP '+r.status+'）'))+'<div class="sub" style="margin-top:6px">画面を再読み込みしてもう一度お試しください。</div></div>';
     return;
   }
   document.getElementById('traineeDetailTitle').textContent=(d.profile?.player_name||'研修生')+' / 研修履歴';
   const s=d.stats||{};
   const history=Array.isArray(d.history)?d.history:[];
   detail.innerHTML=
     '<div class="card"><div class="sub">Discord</div><b>'+esc(d.profile?.discord_id||'未登録')+'</b>'+
     '<div class="sub" style="margin-top:8px">'+esc([d.profile?.affiliation,d.profile?.rank].filter(Boolean).join(' / ')||'所属・階級 未登録')+'</div>'+
     (d.profile?.all_completed_at?'<div style="margin-top:10px;padding:10px;border:1px solid #d7ad45;border-radius:12px;background:#fff9df"><b>🏅 全研修修了</b><div class="sub">修了日：'+esc(String(d.profile.all_completed_at).replaceAll('-','/'))+'</div></div>':'')+
     '<div class="grid" style="margin-top:9px">'+
       '<div class="stat"><span class="sub">承認待ち</span><b>'+(s.pending||0)+'</b></div>'+
       '<div class="stat"><span class="sub">予約確定</span><b>'+(s.reserved||0)+'</b></div>'+
       '<div class="stat"><span class="sub">受講済み</span><b>'+(s.completed||0)+'</b></div>'+
       '<div class="stat"><span class="sub">再受講</span><b>'+(s.retake||0)+'</b></div>'+
     '</div></div>'+
     '<div class="section">履歴</div>'+
     (history.length?history.map(x=>
       '<div class="card"><div class="between"><div><span class="pill '+esc(x.status)+'">'+esc(labels[x.status]||x.status)+'</span>'+
       '<div class="title" style="margin-top:7px">'+esc(x.title||'研修')+'</div>'+
       '<div class="meta">'+
         (x.training_date?'<span>📅 '+fmt(x.training_date)+'</span>':'')+
         ((x.start_time||x.confirmed_time)?'<span>🕒 '+esc(x.start_time||x.confirmed_time||'')+(x.end_time?'〜'+esc(x.end_time):'')+'</span>':'')+
       '</div></div></div>'+
       (x.note?'<div class="sub">備考：'+esc(x.note)+'</div>':'')+
       '</div>').join(''):'<div class="empty">履歴がありません。</div>');
 }catch(err){
   detail.innerHTML='<div class="notice error">研修履歴を取得できませんでした。再読み込みしてお試しください。</div>';
 }
}
function closeTraineeDetail(){document.getElementById('traineeModal').classList.remove('open')}
function fmt(d){return new Date(d+'T00:00:00').toLocaleDateString('ja-JP',{month:'numeric',day:'numeric',weekday:'short'})}


async function loadSurveyDeleteManager(){
 const el=document.getElementById('surveyDeleteManagerList');
 if(!el)return;
 el.innerHTML='<div class="empty">読み込み中...</div>';

 try{
   const r=await fetch('/api/admin/surveys',{headers:auth()});
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     el.innerHTML='<div class="notice error">'+esc(d.error||'アンケート結果を読み込めませんでした')+'</div>';
     return;
   }

   const rows=Array.isArray(d.rows)?d.rows:[];
   el.innerHTML=rows.length
     ?rows.map(x=>
       '<div class="card">'+
         '<div class="between">'+
           '<div style="min-width:0;flex:1">'+
             '<b>'+esc(x.training_title||'研修')+'</b>'+
             '<div class="sub">'+esc(x.player_name||'')+' / '+esc(x.assigned_instructor||'')+'</div>'+
             '<div class="sub">教官 '+Number(x.instructor_rating||0)+'｜内容 '+Number(x.content_rating||0)+'｜難易度／進行速度 '+Number(x.difficulty_rating||0)+'｜満足 '+Number(x.satisfaction_rating||0)+'</div>'+
           '</div>'+
           '<button class="btn small" style="border-color:#d97b73;color:#9d2d24" type="button" onclick="deleteSurveyResult('+Number(x.id)+')">削除</button>'+
         '</div>'+
       '</div>'
     ).join('')
     :'<div class="empty">アンケート結果はありません。</div>';
 }catch(_){
   el.innerHTML='<div class="notice error">アンケート結果の読み込みに失敗しました。</div>';
 }
}

async function deleteSurveyResult(id){
 if(!confirm(
   'このアンケート結果を削除しますか？\n\n'+
   '削除すると、その研修は研修生側で再び「アンケート未回答」として扱われます。'
 ))return;

 const r=await fetch('/api/admin/surveys/'+id,{method:'DELETE',headers:auth()});
 const d=await r.json().catch(()=>({}));

 if(!r.ok){
   alert(d.error||'アンケート結果を削除できませんでした');
   return;
 }

 alert('アンケート結果を削除しました。');
 await loadSurveyDeleteManager();
 await loadAdminSurveys();
}

async function deleteAllSurveyResults(){
 if(!confirm(
   '全件削除しますか？\n\n'+
   'すべての回答が消え、該当する研修生は再びアンケート未回答として扱われます。'
 ))return;

 if(!confirm('本当に全件削除しますか？\nこの操作は元に戻せません。'))return;

 const r=await fetch('/api/admin/surveys/delete-all',{method:'POST',headers:auth()});
 const d=await r.json().catch(()=>({}));

 if(!r.ok){
   alert(d.error||'アンケート結果を一括削除できませんでした');
   return;
 }

 alert('アンケート結果を '+Number(d.deleted||0)+'件 削除しました。');
 await loadSurveyDeleteManager();
 await loadAdminSurveys();
}



let surveyData322=[];
async function loadSurveyAnalysis322(){
 const el=document.getElementById('surveyAnalysis322');if(!el)return;
 const r=await fetch('/api/admin/surveys/analysis',{headers:auth()});const d=await r.json();if(!r.ok){el.textContent=d.error||'読込失敗';return;}
 surveyData322=d.rows||[];const rows=surveyData322;
 const month=x=>{const dt=new Date(x.created_at);return Number.isNaN(dt.getTime())?'不明':new Intl.DateTimeFormat('sv-SE',{timeZone:'Asia/Tokyo',year:'numeric',month:'2-digit'}).format(dt)};
 const avg=(a,k)=>(a.reduce((n,x)=>n+Number(x[k]),0)/a.length).toFixed(2);
 const group=(key,k)=>{const m=new Map();rows.forEach(x=>{const v=key(x);if(!m.has(v))m.set(v,[]);m.get(v).push(x)});return [...m].sort((a,b)=>a[0].localeCompare(b[0])).map(([v,a])=>'<div style="margin:8px 0"><b>'+esc(v)+'</b> '+a.length+'件 / '+avg(a,k)+'/5<div style="height:8px;background:#e2e8f0;border-radius:5px"><div style="height:8px;background:#28568c;width:'+Number(avg(a,k))*20+'%;border-radius:5px"></div></div></div>').join('')||'回答なし'};
 const low=rows.filter(x=>{let a=[];try{a=JSON.parse(x.extra_answers||"[]").map(q=>Number(q.rating))}catch{}return Math.min(x.instructor_rating,x.content_rating,x.satisfaction_rating,...a)<=2});
 const comments=rows.filter(x=>x.comment);const categories=[['説明・理解',/説明|理解|分か|わか/],['操作・実践',/操作|実践|練習/],['時間・進行',/時間|進行|速度/],['改善要望',/改善|ほしい|欲しい|要望/]];
 const detail=x=>'<div class="notice">'+esc(x.player_name)+' / '+esc(x.training_title)+' / '+esc(x.assigned_instructor)+'<br>'+esc(x.comment||'')+'<br>'+esc((()=>{try{return JSON.parse(x.extra_answers||'[]').map(q=>q.label+'：'+q.rating+'/5').join(' / ')}catch{return ''}})())+'</div>';
 el.innerHTML='<div class="between"><b>アンケート分析</b><button class="btn small" onclick="loadSurveyAnalysis322()">更新</button></div><p>全回答 '+rows.length+'件 / 低評価 '+low.length+'件</p><button class="btn small" onclick="exportSurvey322()">CSV出力</button>'+[['学科別・内容評価',group(x=>x.training_title,'content_rating')],['月別・満足度',group(month,'satisfaction_rating')],['教官別・月次評価推移',group(x=>x.assigned_instructor+' / '+month(x),'instructor_rating')],['低評価（2以下）',low.map(detail).join('')||'なし'],['自由記述（キーワード分類・重複あり）',categories.map(([n,re])=>esc(n)+'：'+comments.filter(x=>re.test(x.comment)).length+'件').join('<br>')+'<br>その他：'+comments.filter(x=>!categories.some(c=>c[1].test(x.comment))).length+'件'],['未回答者 '+d.pending.length+'件',d.pending.map(x=>'<div class="notice">'+esc(x.player_name)+' / '+esc(x.training_title)+' / '+(x.completed_at&&Number.isFinite(Date.parse(x.completed_at))?Math.max(0,Math.floor((Date.now()-Date.parse(x.completed_at))/86400000))+'日':'日数不明')+'</div>').join('')||'なし'],['追加設問管理',d.questions.map(q=>'<div class="between">'+esc(q.label)+'<button class="btn small" onclick="editSurveyQuestion322('+Number(q.id)+')">変更・停止</button></div>').join('')+'<button class="btn small" onclick="editSurveyQuestion322(0)">追加</button>'],['追加設問回答',rows.filter(x=>x.extra_answers&&x.extra_answers!=='[]').map(detail).join('')||'なし']].map(([n,h])=>'<details style="margin-top:12px"><summary><b>'+n+'</b></summary>'+h+'</details>').join('');
}
async function editSurveyQuestion322(id){const label=prompt(id?'新しい設問名（空欄で停止）':'追加する設問名（5段階評価）');if(label===null||(!id&&!label.trim()))return;const r=await fetch('/api/admin/surveys/questions',{method:'POST',headers:{...auth(),'content-type':'application/json'},body:JSON.stringify({id,label})});if(!r.ok){alert('保存失敗');return;}await loadSurveyAnalysis322();}
function exportSurvey322(){const keys=['player_name','training_title','assigned_instructor','instructor_rating','content_rating','difficulty_rating','satisfaction_rating','comment','created_at','extra_answers'];const cell=v=>{let x=String(v??'');if(/^[=+@-]/.test(x)||x.charCodeAt(0)===9||x.charCodeAt(0)===13)x="'"+x;return '"'+x.replace(/"/g,'""')+'"'};const csv=[keys.join(','),...surveyData322.map(x=>keys.map(k=>cell(x[k])).join(','))].join(String.fromCharCode(13,10));const url=URL.createObjectURL(new Blob([String.fromCharCode(65279),csv],{type:'text/csv;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download='survey-results.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
async function loadAdminSurveys(){
 const s=document.getElementById('surveySummary');
 const l=document.getElementById('surveyAdminList');
 const sd=document.getElementById('surveySummaryDedicated');
 const ld=document.getElementById('surveyAdminListDedicated');
 const countEl=document.getElementById('surveyResponseCount');
 if(!s&&!l&&!sd&&!ld)return;
 const r=await fetch('/api/admin/surveys',{headers:auth()});
 const d=await r.json().catch(()=>({}));
 if(!r.ok)return;
 const summary=Array.isArray(d.summary)?d.summary:[];
 const summaryHtml=summary.length?summary.map(x=>
   '<div class="card" style="margin-top:7px"><div class="between"><b>'+esc(x.assigned_instructor)+'</b><span class="pill">'+Number(x.responses||0)+'件</span></div>'+
   '<div class="sub">教官 ★'+Number(x.avg_instructor_rating||0).toFixed(2)+' ｜ 内容 ★'+Number(x.avg_content_rating||0).toFixed(2)+' ｜ 満足度 ★'+Number(x.avg_satisfaction_rating||0).toFixed(2)+'</div></div>'
 ).join(''):'<div class="empty">回答はまだありません。</div>';
 if(s)s.innerHTML=summaryHtml;
 if(sd)sd.innerHTML=summaryHtml;
 const rows=Array.isArray(d.rows)?d.rows:[];
 const listHtml=rows.length?rows.map(x=>
   '<div class="card" style="margin-top:7px"><b>'+esc(x.training_title||'研修')+'</b><div class="sub">'+esc(x.player_name||'')+' / '+esc(x.assigned_instructor||'')+'</div>'+
   '<div class="sub">教官 '+x.instructor_rating+'/5 ｜ 内容 '+x.content_rating+'/5 ｜ 難易度／進行速度 '+x.difficulty_rating+'/5 ｜ 満足度 '+x.satisfaction_rating+'/5</div>'+
   (x.comment?'<div class="notice" style="margin-top:6px">'+esc(x.comment)+'</div>':'')+'</div>'
 ).join(''):'<div class="empty">回答はありません。</div>';
 if(l)l.innerHTML=listHtml;
 if(ld)ld.innerHTML=listHtml;
 if(countEl)countEl.textContent=rows.length+'件';
}

async function loadAdmin(){
 if(!instructorRows.length){
   const ir=await fetch('/api/admin/instructors',{headers:auth(),cache:'no-store'});
   if(ir.status===401)return logout();
   if(ir.ok)instructorRows=await ir.json().catch(()=>[]);
 }

 // 「研修管理」は廃止済みのため、旧 adminList/render() は呼ばない。
 // ダッシュボード集計を直接読み込む。
 const s=await fetch('/api/admin/stats',{headers:auth(),cache:'no-store'});
 if(s.status===401)return logout();
 const st=await s.json().catch(()=>({}));
 if(!s.ok){
   console.error('dashboard stats error',st);
   return;
 }

 dashboardToday=String(st.today_date||'');
 dashboardWeekEnd=String(st.week_end||'');
 const values={
   dashToday:st.today,
   dashWeek:st.week,
   dashOverdue:st.overdue,
   dashNeedsAction:st.needs_action,
   dashFullCompleted:st.full_completed,
   dashPending:st.pending,
   dashUnassigned:st.unassigned,
   dashOrientationPending:st.orientation_pending,
   dashExpired:st.expired,
   dashRetake:st.retake,
   dashTrainees:st.trainees,
   dashInProgress:st.in_progress,
   dashFullCompletedMini:st.full_completed,
   dashRetakeTrainees:st.retake_trainees
 };
 Object.entries(values).forEach(([id,v])=>{
   const el=document.getElementById(id);
   if(el)el.textContent=String(Number(v||0));
 });
}
function render(){const e=document.getElementById('adminList');if(!e)return;if(!trainings.length){e.innerHTML='<div class="empty">研修がありません。「＋研修追加」から作成してください。</div>';return}
 e.innerHTML=trainings.map(t=>{
   const placeholder=String(t.training_date||'')==='2099-12-31' && String(t.start_time||'')==='00:00' && Number(t.capacity||0)===999;
   const schedule=placeholder
     ?'<div class="meta"><span>📅 申請時に希望日時を指定</span></div>'
     :'<div class="meta"><span>📅 '+fmt(t.training_date)+'</span><span>🕒 '+esc(t.start_time)+(t.end_time?'〜'+esc(t.end_time):'')+'</span>'+(t.location?'<span>📍 '+esc(t.location)+'</span>':'')+'</div>';
   const count=placeholder?'':'<span class="pill">'+t.active_count+'/'+t.capacity+'名</span>';
   return '<div class="card"><div class="between"><div><span class="pill">'+esc(t.category||'一般研修')+'</span><div class="title" style="margin-top:7px">'+esc(t.title)+(Number(t.pending_count)>0?' <span class="pill pending">申請 '+t.pending_count+'</span>':'')+'</div>'+schedule+'</div>'+count+'</div><div class="row" style="margin-top:8px"><button class="btn small resBtn" data-id="'+t.id+'" data-title="'+encodeURIComponent(t.title)+'">参加者管理</button><button class="btn small editBtn" data-id="'+t.id+'">編集</button><button class="btn danger small delBtn" data-id="'+t.id+'">削除</button></div></div>';
 }).join('');
 document.querySelectorAll('.resBtn').forEach(btn=>btn.addEventListener('click',()=>openReservations(Number(btn.dataset.id),decodeURIComponent(btn.dataset.title))));
 document.querySelectorAll('.editBtn').forEach(btn=>btn.addEventListener('click',()=>openTraining(Number(btn.dataset.id))));
 document.querySelectorAll('.delBtn').forEach(btn=>btn.addEventListener('click',()=>deleteTraining(Number(btn.dataset.id))));
}
async function openTraining(id){
 const t=id?trainings.find(x=>x.id===id):null;
 document.getElementById('trainingMsg').innerHTML='';
 document.getElementById('trainingModal').classList.add('open');
 document.getElementById('trainingModalTitle').textContent=t?'研修を編集':'研修を追加';
 document.getElementById('trainingId').value=t?.id||'';
 document.getElementById('title').value=t?.title||'';
 document.getElementById('description').value=t?.description||'';
 if(!instructorRows.length)await loadInstructors();
 refreshInstructorSelect(t?.instructor||'');
}
function closeTraining(){document.getElementById('trainingModal').classList.remove('open')}
async function saveTraining(){
 const modalMsg=document.getElementById('trainingMsg');
 const title=document.getElementById('title').value.trim();
 const description=document.getElementById('description').value.trim();
 const instructor=document.getElementById('instructor').value.trim();

 if(!title){
   modalMsg.innerHTML='<div class="notice error">研修名を入力してください。</div>';
   document.getElementById('title').focus();return;
 }

 const id=document.getElementById('trainingId').value;
 const existing=id?trainings.find(x=>String(x.id)===String(id)):null;

 // DBの必須項目は画面に出さず内部値で保持
 const body={
   category:'一般研修',
   title,
   description,
   training_date:existing?.training_date||'2099-12-31',
   capacity:999,
   start_time:existing?.start_time||'00:00',
   end_time:'',
   instructor,
   location:''
 };

 const saveBtn=document.getElementById('trainingSaveBtn');
 const oldText=saveBtn.textContent;
 saveBtn.disabled=true;saveBtn.textContent='保存中...';
 modalMsg.innerHTML='<div class="notice">保存しています...</div>';
 try{
   const r=await fetch(id?'/api/admin/trainings/'+id:'/api/admin/trainings',{
     method:id?'PUT':'POST',
     headers:auth(),
     body:JSON.stringify(body)
   });
   let d={};try{d=await r.json()}catch(_){}
   if(!r.ok){
     modalMsg.innerHTML='<div class="notice error">'+esc(d.error||('保存できませんでした（HTTP '+r.status+'）'))+'</div>';
     return;
   }
   closeTraining();
   msg('研修を保存しました','success');
   await loadAdmin();
 }catch(e){
   modalMsg.innerHTML='<div class="notice error">通信エラーで保存できませんでした。</div>';
 }finally{
   saveBtn.disabled=false;saveBtn.textContent=oldText;
 }
}
async function deleteTraining(id){if(!confirm('この研修と関連予約を削除しますか？'))return;const r=await fetch('/api/admin/trainings/'+id,{method:'DELETE',headers:auth()});if(r.ok){msg('削除しました','success');loadAdmin()}}
async function openReservations(id,title){activeTrainingId=id;activeTrainingTitle325=title;document.getElementById('resTitle').textContent=title+' / 参加者管理';document.getElementById('resModal').classList.add('open');await loadReservations()}
function closeReservations(){document.getElementById('resModal').classList.remove('open')}
async function loadReservations(){
 const sheet=document.querySelector('#resModal .sheet');
 const oldScroll=sheet?sheet.scrollTop:0;
 const r=await fetch('/api/admin/trainings/'+activeTrainingId+'/reservations',{headers:auth()});
 const data=await r.json().catch(()=>({}));
 const e=document.getElementById('resList');
 if(!r.ok){e.innerHTML='<div class="notice error">'+esc(data.error||'参加者を取得できませんでした')+'</div>';return}
 if(!data.length){e.innerHTML='<div class="empty">申請者はいません。</div>';return}
 e.innerHTML=data.map(x=>{
   const p1=[x.preferred_date||'',x.preferred_time||''].filter(Boolean).join(' ');
   const p2=[x.preferred_date2||'',x.preferred_time2||''].filter(Boolean).join(' ');
   const p3=[x.preferred_date3||'',x.preferred_time3||''].filter(Boolean).join(' ');
   const confirmed=[x.confirmed_date||'',x.confirmed_time||''].filter(Boolean).join(' ');
   const choices=[
     p1?'<option value="1" '+(Number(x.confirmed_preference)===1?'selected':'')+'>第1希望：'+esc(p1)+'</option>':'',
     p2?'<option value="2" '+(Number(x.confirmed_preference)===2?'selected':'')+'>第2希望：'+esc(p2)+'</option>':'',
     p3?'<option value="3" '+(Number(x.confirmed_preference)===3?'selected':'')+'>第3希望：'+esc(p3)+'</option>':''
   ].filter(Boolean).join('');
   return '<div class="res"><div class="between"><div><b>'+esc(x.player_name)+'</b> <span class="pill '+esc(x.status)+'">'+esc(labels[x.status]||x.status)+'</span><div class="sub">：'+esc(x.discord_id||'未登録')+'</div></div></div>'+
   (confirmed?'<div class="sub" style="margin-top:6px;font-weight:900">✅ 確定日時：'+esc(confirmed)+'</div>':'')+
   (x.note?'<div class="sub" style="margin-top:6px">備考：'+esc(x.note)+'</div>':'')+
   instructorCourseManual325(activeTrainingTitle325)+
   ((isFinalEmploymentExamName(activeTrainingTitle325)||isViolationTestName(activeTrainingTitle325)||isAcademicTestName328(activeTrainingTitle325))?'<a class="btn primary" style="display:block;text-align:center;margin:8px 0" href="/admin/written-exam?reservation='+Number(x.id)+'&kind='+(isViolationTestName(activeTrainingTitle325)?'violation':isFinalEmploymentExamName(activeTrainingTitle325)?'recruitment':'academic')+'">'+(isViolationTestName(activeTrainingTitle325)?'違反テスト':isFinalEmploymentExamName(activeTrainingTitle325)?'本採用筆記試験':'学科テスト')+'・受験管理</a>':'')+
   (x.status==='pending'?'<div class="field" style="margin:10px 0"><label>承認する日時</label><select id="reservationPreference_'+x.id+'"><option value="">希望日時を選択</option>'+choices+'</select></div>':'')+
   '<div class="field" style="margin:10px 0"><label>担当教官</label><select id="reservationInstructor_'+x.id+'"><option value="">担当教官を選択</option>'+instructorRows.map(i=>'<option value="'+esc(i.name)+'" '+(x.assigned_instructor===i.name?'selected':'')+'>'+esc(i.name)+'</option>').join('')+'</select></div><div class="statusButtons">'+
   (x.status==='pending'?'<button class="btn primary small statusBtn" data-id="'+x.id+'" data-status="reserved">日時を選んで承認</button>':'')+
   '<button class="btn small statusBtn" data-id="'+x.id+'" data-status="completed">受講済み</button><button class="btn small statusBtn" data-id="'+x.id+'" data-status="absent">欠席</button><button class="btn danger small statusBtn" data-id="'+x.id+'" data-status="cancelled">取消</button><button class="btn danger small hardDeleteReservationBtn" data-id="'+x.id+'">申請を完全削除</button></div></div>';
 }).join('');
 document.querySelectorAll('.statusBtn').forEach(btn=>btn.addEventListener('click',()=>setStatus(Number(btn.dataset.id),btn.dataset.status)));
 document.querySelectorAll('.hardDeleteReservationBtn').forEach(btn=>btn.addEventListener('click',()=>hardDeleteReservation(Number(btn.dataset.id))));
 if(sheet)requestAnimationFrame(()=>{sheet.scrollTop=oldScroll});
}
async function hardDeleteReservation(id){
 if(!confirm('この申請・受講履歴を完全に削除しますか？\nこの操作は元に戻せません。'))return;
 const r=await fetch('/api/admin/reservations/'+id,{method:'DELETE',headers:auth()});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'完全削除できませんでした');return}
 await loadReservations();
 await loadAdmin();
}
async function setStatus(id,status){
 let assigned_instructor='';
 let confirmed_preference=0;
 if(status==='reserved'){
   const sel=document.getElementById('reservationInstructor_'+id);
   const pref=document.getElementById('reservationPreference_'+id);
   assigned_instructor=sel?sel.value.trim():'';
   confirmed_preference=pref?Number(pref.value||0):0;
   if(!confirmed_preference){alert('第1〜第3希望から承認する日時を選択してください。');return}
   if(!assigned_instructor){alert('担当教官を選択してから承認してください。');return}
 }

 const buttons=[...document.querySelectorAll('.statusBtn[data-id="'+id+'"]')];
 buttons.forEach(b=>b.disabled=true);

 try{
   const r=await fetch('/api/admin/reservations/'+id,{
     method:'PATCH',
     headers:auth(),
     body:JSON.stringify({status,assigned_instructor,confirmed_preference})
   });
   const d=await r.json().catch(()=>({}));
   if(!r.ok){
     alert((d.error||'更新できませんでした')+(d.detail?'\n'+d.detail:''));
     return;
   }

   // 参加者管理モーダルを閉じず、その場で最新状態へ更新
   await loadReservations();

   // 背景の研修一覧にある人数・状態も同時更新
   await loadAdmin();

   // モーダルが再描画されても、同じ研修を開いたまま維持
   if(activeTrainingId){
     const t=trainings.find(x=>Number(x.id)===Number(activeTrainingId));
     if(t){
       document.getElementById('resTitle').textContent=t.title+' / 参加者管理';
     }
   }
 }catch(e){
   alert('通信エラーで更新できませんでした。');
 }finally{
   buttons.forEach(b=>b.disabled=false);
 }
}
async function uploadAsWorker(){
 const input=document.getElementById('workerFile');
 const btn=document.getElementById('workerUploadBtn');
 const msgEl=document.getElementById('workerUploadMsg');
 const file=input?.files?.[0];
 if(!file){msgEl.innerHTML='<div class="notice error">JSファイルを選択してください。</div>';return}
 btn.disabled=true;btn.textContent='アップロード中...';
 msgEl.innerHTML='<div class="notice">worker.jsとしてGitHubへ送信しています...</div>';
 try{
   const fd=new FormData();
   fd.append('file',file,file.name);
   const r=await fetch('/api/admin/github/upload-worker',{method:'POST',headers:adminPassword?{'x-admin-password':adminPassword}:{},body:fd});
   const d=await r.json().catch(()=>({}));
   if(!r.ok){msgEl.innerHTML='<div class="notice error">'+esc(d.error||'アップロードに失敗しました')+'</div>';return}
   msgEl.innerHTML='<div class="notice success">worker.jsをGitHubへ更新しました。Cloudflareのビルド状況を確認します。</div>';
   input.value='';
   try{startBuildWatch()}catch(watchError){
     console.error('build watch error',watchError);
     msgEl.innerHTML+='<div class="notice">GitHubへの更新は成功しました。ビルド状況は手動更新でも確認できます。</div>';
   }
 }catch(e){
   msgEl.innerHTML='<div class="notice error">'+esc(e?.message||'通信エラーでアップロードできませんでした。')+'</div>';
 }finally{
   btn.disabled=false;btn.textContent='worker.jsとして更新';
 }
}

function updateFileInfo(){
  const files=[...document.getElementById('gitFile').files];
  const el=document.getElementById('gitFileInfo');
  if(!files.length){el.textContent='ファイル未選択';return}
  const total=files.reduce((n,f)=>n+f.size,0);
  el.textContent=files.length+'個選択 ・ 合計 '+(total/1024).toFixed(total>1024?0:1)+' KB';
}
document.getElementById('trainingSaveBtn')?.addEventListener('click',saveTraining);
document.getElementById('traineeSearch')?.addEventListener('input',renderTrainees);
document.getElementById('traineeFilter168')?.addEventListener('change',renderTrainees);
document.getElementById('traineeSort168')?.addEventListener('change',renderTrainees);
document.getElementById('createProgramBtn')?.addEventListener('click',createProgram);
document.getElementById('createInstructorBtn')?.addEventListener('click',createInstructor);
document.getElementById('saveAvailabilityBtn')?.addEventListener('click',saveInstructorAvailability);
document.getElementById('availabilityModeSlots')?.addEventListener('click',()=>setAvailabilityMode('slots'));
document.getElementById('availabilityModeRange')?.addEventListener('click',()=>setAvailabilityMode('range'));
buildAvailabilitySlotButtons();
setAvailabilityMode('slots');



function zipNotice(t,c){
 const e=document.getElementById('zipUploadMsg');
 if(e)e.innerHTML='<div class="notice '+(c||'')+'">'+esc(t)+'</div>';
}
function readU16(v,o){return v.getUint16(o,true)}
function readU32(v,o){return v.getUint32(o,true)}
async function inflateRaw(bytes){
 if(typeof DecompressionStream!=='function')throw new Error('このブラウザはZIP展開に対応していません');
 let ds;
 try{ds=new DecompressionStream('deflate-raw')}catch(_){throw new Error('このブラウザではZIPの圧縮方式を展開できません')}
 const ab=await new Response(new Blob([bytes]).stream().pipeThrough(ds)).arrayBuffer();
 return new Uint8Array(ab);
}
async function unzipBrowser(file){
 const buf=await file.arrayBuffer();
 const u8=new Uint8Array(buf),v=new DataView(buf);
 let eocd=-1;
 for(let i=u8.length-22;i>=Math.max(0,u8.length-65557);i--){
   if(readU32(v,i)===0x06054b50){eocd=i;break}
 }
 if(eocd<0)throw new Error('ZIPの終端情報が見つかりません');
 const count=readU16(v,eocd+10);
 const cdOffset=readU32(v,eocd+16);
 const decoder=new TextDecoder('utf-8');
 const entries=[];
 let p=cdOffset;
 for(let n=0;n<count;n++){
   if(readU32(v,p)!==0x02014b50)throw new Error('ZIPのファイル一覧を読み取れません');
   const method=readU16(v,p+10);
   const compSize=readU32(v,p+20);
   const uncompSize=readU32(v,p+24);
   const nameLen=readU16(v,p+28);
   const extraLen=readU16(v,p+30);
   const commentLen=readU16(v,p+32);
   const localOffset=readU32(v,p+42);
   const name=decoder.decode(u8.slice(p+46,p+46+nameLen)).replace(/\\/g,'/');
   p+=46+nameLen+extraLen+commentLen;
   if(!name || name.endsWith('/') || name.startsWith('__MACOSX/') || name.split('/').some(x=>x==='..'))continue;
   if(readU32(v,localOffset)!==0x04034b50)throw new Error('ZIP内ファイルを読み取れません');
   const ln=readU16(v,localOffset+26),le=readU16(v,localOffset+28);
   const dataStart=localOffset+30+ln+le;
   const compressed=u8.slice(dataStart,dataStart+compSize);
   let data;
   if(method===0)data=compressed;
   else if(method===8)data=await inflateRaw(compressed);
   else throw new Error('未対応のZIP圧縮方式です（方式 '+method+'）');
   if(uncompSize && data.length!==uncompSize)throw new Error(name+' の展開サイズが一致しません');
   entries.push({name,data});
 }
 if(!entries.length)throw new Error('ZIP内に更新できるファイルがありません');

 // Strip one common top-level folder, e.g. lomita-xxx-v1.09/worker.js -> worker.js
 const firstParts=entries.map(e=>e.name.split('/'));
 const commonRoot=firstParts.every(a=>a.length>1 && a[0]===firstParts[0][0]) ? firstParts[0][0] : '';
 return entries.map(e=>({
   path: commonRoot ? e.name.slice(commonRoot.length+1) : e.name,
   data:e.data
 })).filter(e=>e.path && !e.path.endsWith('/'));
}
async function uploadZipToGitHub(){
 const input=document.getElementById('zipFile');
 const btn=document.getElementById('zipUploadBtn');
 const file=input?.files?.[0];
 if(!file){zipNotice('ZIPファイルを選択してください','error');return}
 btn.disabled=true;btn.textContent='ZIPを展開中...';
 try{
   const entries=await unzipBrowser(file);
   if(entries.length>30)throw new Error('一度に更新できるファイルは30個までです');
   const total=entries.reduce((s,e)=>s+e.data.length,0);
   if(total>10*1024*1024)throw new Error('展開後の合計サイズは10MB以下にしてください');

   btn.textContent='GitHubへ更新中...';
   const form=new FormData();
   entries.forEach((e,i)=>{
     form.append('files',new File([e.data],e.path.split('/').pop()||('file'+i)));
     form.append('paths',e.path);
   });
   form.append('message','admin zip update: '+file.name);

   const headers={};
   if(adminPassword)headers['x-admin-password']=adminPassword;
   const r=await fetch('/api/admin/github/upload-zip-contents',{method:'POST',headers,body:form});
   const d=await r.json().catch(()=>({}));
   if(!r.ok)throw new Error(d.error||'GitHub更新に失敗しました');
   zipNotice('ZIP内 '+Number(d.updated||entries.length)+' ファイルをGitHubへ更新しました。Cloudflareのビルドを確認してください。','success');
   input.value='';
   const info=document.getElementById('zipFileInfo');
   if(info)info.textContent='ZIP未選択';
   loadBuildStatus(true);
 }catch(e){
   zipNotice(String(e?.message||e),'error');
 }finally{
   btn.disabled=false;btn.textContent='ZIPの中身をGitHubへ更新';
 }
}
document.getElementById('zipFile')?.addEventListener('change',e=>{
 const f=e.target.files?.[0];
 const info=document.getElementById('zipFileInfo');
 if(info)info.textContent=f?f.name+' / '+Math.ceil(f.size/1024)+'KB':'ZIP未選択';
});

async function uploadToGitHub(){
  const files=[...document.getElementById('gitFile').files];
  const out=document.getElementById('gitMsg');
  const btn=document.getElementById('gitUploadBtn');
  if(!files.length){out.innerHTML='<div class="notice error">ファイルを選択してください</div>';return}
  if(files.some(f=>f.size>5*1024*1024)){out.innerHTML='<div class="notice error">1ファイル5MB以下にしてください</div>';return}
  if(files.reduce((n,f)=>n+f.size,0)>12*1024*1024){out.innerHTML='<div class="notice error">合計12MB以下にしてください</div>';return}
  const form=new FormData();
  files.forEach(file=>form.append('files',file,file.name));
  form.append('path',document.getElementById('gitPath').value.trim());
  form.append('message',document.getElementById('gitCommit').value.trim()||('admin upload: '+files.length+' files'));
  btn.disabled=true; btn.textContent=files.length+'個をアップロード中...';
  out.innerHTML='<div class="notice">'+files.length+'個のファイルを1回のコミットでGitHubへ送信しています...</div>';
  try{
    const r=await fetch('/api/admin/github/upload',{method:'POST',headers:{'x-admin-password':adminPassword},body:form});
    const d=await r.json();
    if(!r.ok) throw new Error(d.error||'アップロードに失敗しました');
    out.innerHTML='<div class="notice success">'+d.count+'個のファイルをGitHubへアップロードしました。ビルド状況を自動確認します。</div>';
    document.getElementById('gitFile').value=''; updateFileInfo();
    try{startBuildWatch()}catch(watchError){
      console.error('build watch error',watchError);
      out.innerHTML+='<div class="notice">GitHubへのアップロードは成功しました。ビルド状況は上の「更新」ボタンで確認できます。</div>';
    }
  }catch(e){
    out.innerHTML='<div class="notice error">'+esc(e.message)+'</div>';
  }finally{
    btn.disabled=false; btn.textContent='GitHubへまとめてアップロード';
  }
}
function buildLabel(s){return {waiting:'⏳ ビルド待機中',building:'🔄 ビルド中',success:'✅ ビルド成功',failure:'❌ ビルド失敗'}[s]||'ℹ️ 状況不明'}
async function loadBuildStatus(manual=false){
  const box=document.getElementById('buildStatus'), details=document.getElementById('buildChecks'), commit=document.getElementById('buildCommit'), btn=document.getElementById('buildRefreshBtn');
  if(!box)return; if(manual){btn.disabled=true;btn.textContent='確認中...'}
  try{
    const r=await fetch('/api/admin/github/build-status',{headers:{'x-admin-password':adminPassword}}); const d=await r.json();
    if(!r.ok)throw new Error(d.error||'取得できませんでした');
    const klass=d.state==='success'?'success':d.state==='failure'?'error':'';
    box.className='notice '+klass; box.textContent=buildLabel(d.state)+(d.summary?' — '+d.summary:'');
    commit.textContent=(d.sha?d.sha.slice(0,7)+' ・ ':'')+(d.message||'')+(d.updated_at?' ・ '+new Date(d.updated_at).toLocaleString('ja-JP'):'');
    details.innerHTML=(d.checks||[]).map(x=>'• '+esc(x.name)+'：'+esc(x.label)).join('<br>') || 'Cloudflareのチェック結果を待っています。';
    if((d.state==='success'||d.state==='failure') && buildTimer){clearInterval(buildTimer);buildTimer=null}
  }catch(e){box.className='notice error';box.textContent='ビルド状況を取得できません：'+e.message}
  finally{if(manual){btn.disabled=false;btn.textContent='更新'}}
}
function startBuildWatch(){
  if(buildTimer){clearInterval(buildTimer);buildTimer=null}
  loadBuildStatus().catch?.(()=>{});
  buildTimer=setInterval(()=>{loadBuildStatus().catch?.(()=>{})},5000);
  setTimeout(()=>{if(buildTimer){clearInterval(buildTimer);buildTimer=null}},120000);
}
document.getElementById('workerUploadBtn')?.addEventListener('click',uploadAsWorker);
document.getElementById('gitFile')?.addEventListener('change',updateFileInfo);
document.getElementById('adminLoginBtn')?.addEventListener('click',login);
document.getElementById('password')?.addEventListener('keydown',e=>{if(e.key==='Enter')login()});

const recordSel=document.getElementById('recordTraineeSelect');
if(recordSel)recordSel.addEventListener('change',e=>{const id=Number(e.target.value||0);if(id)loadTraineeRecordDetail(id);else document.getElementById('traineeRecordView').innerHTML='<div class="empty">研修生を選択してください。</div>';});
const calPrev=document.getElementById('calendarPrevBtn');if(calPrev)calPrev.addEventListener('click',()=>{calendarMonthCursor=new Date(calendarMonthCursor.getFullYear(),calendarMonthCursor.getMonth()-1,1);loadInstructorCalendar();});
const calNext=document.getElementById('calendarNextBtn');if(calNext)calNext.addEventListener('click',()=>{calendarMonthCursor=new Date(calendarMonthCursor.getFullYear(),calendarMonthCursor.getMonth()+1,1);loadInstructorCalendar();});
const calFilter=document.getElementById('calendarInstructorFilter');if(calFilter)calFilter.addEventListener('change',()=>{window.__calendarSelectedInstructor=calFilter.value||'';loadInstructorCalendar();});

async function loadInstructorDiscordLinks(){
 const r=await fetch('/api/admin/instructors');if(!r.ok)return;
 const items=await r.json();window.instructorDiscordItems=items;
 const sel=document.getElementById('linkInstructorId');if(!sel)return;
 sel.innerHTML=items.map(x=>'<option value="'+x.id+'">'+esc(x.name)+(x.discord_user_id?'（連携済み）':'')+'</option>').join('');
 sel.onchange=()=>{const i=items.find(x=>String(x.id)===sel.value);document.getElementById('linkInstructorDiscord').value=i?.discord_user_id||''};sel.onchange();
}
async function saveInstructorDiscord(){
 const id=Number(document.getElementById('linkInstructorId').value),discord_user_id=document.getElementById('linkInstructorDiscord').value.trim();
 const r=await fetch('/api/admin/instructors/discord-link',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({id,discord_user_id})});const d=await r.json();
 document.getElementById('instructorLinkMessage').textContent=r.ok?'保存しました':(d.error||'保存できませんでした');if(r.ok)loadInstructorDiscordLinks();
}
restoreAdmin();
setTimeout(loadInstructorDiscordLinks,1200);



updateJstCurrentTime('admin');setInterval(()=>updateJstCurrentTime('admin'),1000);
`;

async function videoManual(request,env,path,method,owner,admin){
 const isManage=path.startsWith('/admin/video-manual')||path.startsWith('/api/admin/video-manual');
 const fail=(s,n)=>json({error:s},n);
 if(isManage&&!owner)return fail('管理者専用です',403);
 if(!env.MANUAL_VIDEOS)return fail('R2の設定が必要です',503);
 await env.DB.prepare('CREATE TABLE IF NOT EXISTS video_manuals(id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT NOT NULL,category TEXT NOT NULL,published INTEGER NOT NULL,pinned INTEGER NOT NULL,size INTEGER NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP)').run();
 await env.DB.prepare('CREATE TABLE IF NOT EXISTS video_manual_access(discord_id TEXT PRIMARY KEY)').run();
 if(!isManage&&!admin){const p=await getTraineeSession(request,env);if(!p||!await env.DB.prepare('SELECT a.discord_id FROM video_manual_access a JOIN trainee_profiles p ON CAST(p.id AS TEXT)=a.discord_id WHERE p.id=? AND p.discord_user_id IS NOT NULL').bind(p.id).first())return fail('動画閲覧には管理者の許可が必要です',403);}
 if(method!=='GET'&&request.headers.get('origin')!==new URL(request.url).origin)return fail('origin',403);
 const base='/api/admin/video-manual';
 if(path==='/video-manual'||path==='/admin/video-manual')return new Response(videoManualPage(isManage),{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store'}});
 if(path===base+'/access'){
 if(method==='GET')return json((await env.DB.prepare('SELECT p.id,p.player_name,p.discord_user_id,CASE WHEN a.discord_id IS NULL THEN 0 ELSE 1 END allowed FROM trainee_profiles p LEFT JOIN video_manual_access a ON a.discord_id=CAST(p.id AS TEXT) WHERE p.discord_user_id IS NOT NULL AND p.player_name<>\'\' ORDER BY p.player_name').all()).results);
 if(method==='POST'){const b=await request.json();const p=await env.DB.prepare('SELECT discord_user_id FROM trainee_profiles WHERE id=?').bind(Number(b.id)).first();if(!p?.discord_user_id)return fail('研修生が見つかりません',404);await (b.allowed===true?env.DB.prepare('INSERT OR IGNORE INTO video_manual_access VALUES(?)'):env.DB.prepare('DELETE FROM video_manual_access WHERE discord_id=?')).bind(String(b.id)).run();return json({ok:true});}}
 if((path===base||path==='/api/video-manual')&&method==='GET')return json((await env.DB.prepare('SELECT * FROM video_manuals '+(isManage?'':'WHERE published=1 ')+'ORDER BY pinned DESC,created_at DESC').all()).results);
 if(path===base&&method==='POST'){
 const size=Number(request.headers.get('content-length'));if(!size||size>90*1024*1024)return fail('動画は90MB以下にしてください',413);
 if(request.headers.get('content-type')!=='video/mp4')return fail('MP4のみ対応しています',415);
 const id=crypto.randomUUID();await env.MANUAL_VIDEOS.put(id,request.body,{httpMetadata:{contentType:'video/mp4'}});
 try{await env.DB.prepare('INSERT INTO video_manuals(id,title,description,category,published,pinned,size) VALUES(?,?,?,?,0,0,?)').bind(id,'新規動画','','その他',size).run();}catch(e){await env.MANUAL_VIDEOS.delete(id);throw e;}return json({ok:true,id});}
 const m=path.match(/^\/api\/(admin\/)?video-manual\/([a-f0-9-]{36})$/);if(!m)return fail('not found',404);const id=m[2];const v=await env.DB.prepare('SELECT * FROM video_manuals WHERE id=?').bind(id).first();if(!v||(!isManage&&!v.published))return fail('動画がありません',404);
 if(isManage&&method==='PATCH'){const b=await request.json();const title=String(b.title||'').trim().slice(0,120);if(!title)return fail('タイトルを入力してください',400);await env.DB.prepare('UPDATE video_manuals SET title=?,description=?,category=?,published=?,pinned=? WHERE id=?').bind(title,String(b.description||'').slice(0,2000),String(b.category||'その他').slice(0,60),b.published===true?1:0,b.pinned===true?1:0,id).run();return json({ok:true});}
 if(isManage&&method==='DELETE'){await env.DB.prepare('DELETE FROM video_manuals WHERE id=?').bind(id).run();await env.MANUAL_VIDEOS.delete(id);return json({ok:true});}
 if(method==='GET'){const h=new Headers({'content-type':'video/mp4','cache-control':'private, no-store','accept-ranges':'bytes','x-content-type-options':'nosniff'});const range=request.headers.get('range');let opts={},status=200;if(range){const r=range.match(/^bytes=(\d*)-(\d*)$/);if(!r||(!r[1]&&!r[2]))return new Response(null,{status:416,headers:{'content-range':'bytes */'+v.size}});const start=r[1]?Number(r[1]):Math.max(0,v.size-Number(r[2]));const end=r[1]&&r[2]?Math.min(v.size-1,Number(r[2])):v.size-1;if(start>end||start>=v.size)return new Response(null,{status:416,headers:{'content-range':'bytes */'+v.size}});opts={range:{offset:start,length:end-start+1}};h.set('content-range',`bytes ${start}-${end}/${v.size}`);h.set('content-length',String(end-start+1));status=206;}else h.set('content-length',String(v.size));const obj=await env.MANUAL_VIDEOS.get(id,opts);if(!obj)return fail('動画がありません',404);return new Response(obj.body,{status,headers:h});}return fail('method',405);
}
function videoManualPage(manage){return `<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>動画マニュアル</title><style>body{font:16px system-ui;background:#edf1f6;color:#102b46;margin:20px}main{max-width:800px;margin:auto}section{background:white;padding:16px;border-radius:12px;margin:12px 0}input,textarea,button,select{font:inherit;padding:10px;margin:5px 0;max-width:100%;box-sizing:border-box}input:not([type=checkbox]),textarea,select{width:100%}button{background:#102b46;color:white;border:0;border-radius:8px}video{width:100%;max-height:360px}label{display:block}a{color:#102b46}</style><main><small>LOMITA POLICE / ${APP_VERSION}</small><h1>動画マニュアル${manage?'管理':''}</h1><a href="${manage?'/admin':'/trainee'}">戻る</a><p>困ったときに確認できる動画一覧</p><p id="msg" role="status"></p>${manage?'<section><h2>動画登録</h2><input type="file" id="file" accept="video/mp4,.mp4"><button id="upload">アップロード（90MB以下）</button></section><section><h2>研修生の閲覧許可</h2><div id="access"></div></section>':''}<input id="search" placeholder="動画を検索"><select id="category"><option value="">すべてのカテゴリー</option></select><div id="list"></div></main><script>const manage=${manage},base=manage?'/api/admin/video-manual':'/api/video-manual',el=id=>document.getElementById(id);let rows=[];function node(tag,text,parent){const n=document.createElement(tag);if(text!==null)n.textContent=text;parent.append(n);return n}async function api(url,opts){const r=await fetch(url,opts);const d=await r.json();if(!r.ok)throw Error(d.error||'通信エラー');return d}function err(e){el('msg').textContent=e.message}function render(){const list=el('list');list.replaceChildren();for(const v of rows.filter(v=>(!el('category').value||v.category===el('category').value)&&(v.title+' '+v.description).includes(el('search').value))){const c=node('section',null,list);node('h2',(v.pinned?'★ ':'')+v.title,c);node('p',v.category+' / '+v.description,c);const video=node('video',null,c);video.controls=true;video.preload='none';video.playsInline=true;video.src=base+'/'+v.id;if(manage){const fields={};for(const k of ['title','category','description','published','pinned']){const l=node('label',({title:'タイトル',category:'カテゴリー',description:'説明',published:'公開',pinned:'上部固定'})[k],c);const x=node(k==='description'?'textarea':'input',null,l);if(k==='published'||k==='pinned'){x.type='checkbox';x.checked=!!v[k]}else x.value=v[k];fields[k]=x}node('button','保存',c).onclick=async()=>{try{const b={};for(const k in fields)b[k]=fields[k].type==='checkbox'?fields[k].checked:fields[k].value;await api(base+'/'+v.id,{method:'PATCH',headers:{'content-type':'application/json'},body:JSON.stringify(b)});await load()}catch(e){err(e)}};node('button','削除',c).onclick=async()=>{if(confirm('削除しますか？'))try{await api(base+'/'+v.id,{method:'DELETE'});await load()}catch(e){err(e)}}}}}async function load(){rows=await api(base);const old=el('category').value;el('category').replaceChildren(new Option('すべてのカテゴリー',''));for(const c of new Set(rows.map(v=>v.category)))el('category').add(new Option(c,c));el('category').value=old;render()}el('search').oninput=render;el('category').onchange=render;if(manage){el('upload').onclick=async()=>{const f=el('file').files[0];if(!f||!f.name.toLowerCase().endsWith('.mp4')||f.size>90*1024*1024)return err(Error('90MB以下のMP4を選択してください'));el('upload').disabled=true;try{el('msg').textContent='アップロード中…';await api(base,{method:'POST',headers:{'content-type':'video/mp4'},body:f});el('msg').textContent='登録しました。タイトルを編集して公開してください。';await load()}catch(e){err(e)}finally{el('upload').disabled=false}};api(base+'/access').then(rows=>{for(const p of rows){const l=node('label',p.player_name+' ',el('access'));const x=node('input',null,l);x.type='checkbox';x.checked=!!p.allowed;x.onchange=async()=>{x.disabled=true;try{await api(base+'/access',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({id:p.id,allowed:x.checked})})}catch(e){x.checked=!x.checked;err(e)}finally{x.disabled=false}}}}).catch(err)}load().catch(err);</script></html>`;}

async function handle(request, env, ctx) {
 const url=new URL(request.url), path=url.pathname, method=request.method;
 const adminPass=env.ADMIN_PASSWORD || "";
 const pkRoute=path.match(/^\/passkey\/(admin|instructor)$/);if(pkRoute&&method==='GET')return pkPage(pkRoute[1]);
 const pkApi=path.match(/^\/api\/passkey\/(admin|instructor)\/(register-options|register-finish|login-options|login-finish)$/);if(pkApi&&method==='POST')return pkAPI(request,env,pkApi[1],pkApi[2]);
 if(path==='/instructor' && method==='GET')return new Response(instructorPage(),{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store'}});
 if(path==='/instructor/discord/login' && method==='GET'){
  if(!env.DISCORD_CLIENT_ID||!env.DISCORD_CLIENT_SECRET)return json({error:'Discord設定がありません'},503);
  const state=adminRandomHex(),redirect=new URL('/instructor/discord/callback',request.url).toString();
  const params=new URLSearchParams({client_id:String(env.DISCORD_CLIENT_ID),redirect_uri:redirect,response_type:'code',scope:'identify',state});
  return redirectAdmin('https://discord.com/oauth2/authorize?'+params,{'set-cookie':`lomita_instructor_state=${state}; Max-Age=600; Path=/instructor/discord; HttpOnly; Secure; SameSite=Lax`});
 }
 if(path==='/instructor/discord/callback' && method==='GET'){
  const state=url.searchParams.get('state')||'',code=url.searchParams.get('code')||'';
  const m=(request.headers.get('cookie')||'').match(/(?:^|;\s*)lomita_instructor_state=([a-f0-9]{64})/);
  if(!m||m[1]!==state||!code)return json({error:'認証状態が一致しません'},400);
  const redirect=new URL('/instructor/discord/callback',request.url).toString();
  const tr=await fetch('https://discord.com/api/v10/oauth2/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:String(env.DISCORD_CLIENT_ID),client_secret:String(env.DISCORD_CLIENT_SECRET),grant_type:'authorization_code',code,redirect_uri:redirect})});
  if(!tr.ok)return json({error:'Discord認証に失敗しました'},401);
  const tk=await tr.json();const pr=await fetch('https://discord.com/api/v10/users/@me',{headers:{authorization:'Bearer '+tk.access_token}});
  if(!pr.ok)return json({error:'Discordユーザーを確認できません'},401);
  const profile=await pr.json();await ensureInstructorDiscord(env);
  const i=await env.DB.prepare('SELECT MIN(id) AS id FROM instructors WHERE discord_user_id=? HAVING COUNT(*)=1').bind(String(profile.id)).first();
  if(!i){if(!/^\d{15,25}$/.test(String(profile.id)))return json({error:'Discord ID不正'},400);return teacherRegistrationStart(env,profile,'lomita_instructor_state=; Max-Age=0; Path=/instructor/discord; HttpOnly; Secure; SameSite=Lax');}
  const token=adminRandomHex();await env.DB.prepare('INSERT INTO instructor_sessions(token_hash,instructor_id,expires_at) VALUES(?,?,?)').bind(await adminDigest(token),i.id,Date.now()+DISCORD_SESSION_MS).run();
  await pkTicket(env,'instructor',token);
  const h=new Headers({location:'/passkey/instructor','cache-control':'no-store'});h.append('set-cookie',instructorCookie(token,DISCORD_SESSION_SECONDS));h.append('set-cookie','lomita_instructor_state=; Max-Age=0; Path=/instructor/discord; HttpOnly; Secure; SameSite=Lax');return new Response(null,{status:302,headers:h});
 }
 if(path==='/api/instructor/me' && method==='GET'){
  const i=await instructorSession(request,env);if(!i)return json({error:'unauthorized'},401);
  const q=await env.DB.prepare("SELECT r.id,r.player_name,r.status,r.confirmed_date,r.confirmed_time,COALESCE(t.title,'研修') title FROM reservations r LEFT JOIN trainings t ON t.id=r.training_id WHERE r.assigned_instructor=? COLLATE NOCASE ORDER BY r.confirmed_date DESC,r.confirmed_time DESC LIMIT 100").bind(i.name).all();
  return json({name:i.name,rank:i.instructor_rank,reservations:q.results||[]});
 }
 if(path==='/api/instructor/logout' && method==='POST'){
  const m=(request.headers.get('cookie')||'').match(/(?:^|;\s*)lomita_instructor=([a-f0-9]{64})/);
  if(m){await ensureInstructorDiscord(env);await env.DB.prepare('DELETE FROM instructor_sessions WHERE token_hash=?').bind(await adminDigest(m[1])).run()}
  return new Response(JSON.stringify({ok:true}),{headers:{'content-type':'application/json','set-cookie':instructorCookie('',0)}});
 }
 if(path==="/api/version" && method==="GET") return json({version:APP_VERSION});
 if(path==='/admin/discord/login' && method==='GET')return discordLoginStart(request,env);
 if(path==='/admin/discord/callback' && method==='GET')return discordLoginCallback(request,env);
 const getAdminAccount=async()=>{const a=await individualAdminSession(request,env);if(a)return a;const i=await instructorSession(request,env);return i?{...i,role:'instructor'}:null};
 if(path==='/teacher/owner-register'){
  const a=await individualAdminSession(request,env);if(a?.role!=='owner')return json({error:'forbidden'},403);
  await teacherRegistrationSchema(env);
  const owner=await env.DB.prepare("SELECT discord_user_id FROM admin_accounts WHERE id=? AND role='owner' AND active=1").bind(a.id).first();
  const did=String(owner?.discord_user_id||'');if(!/^\d{15,25}$/.test(did))return json({error:'Discord連携済みの管理者アカウントが必要です'},403);
  if(method==='GET'){const rows=(await env.DB.prepare('SELECT id,name,instructor_rank FROM instructors WHERE discord_user_id=?').bind(did).all()).results||[];if(url.searchParams.has('status'))return json({registered:rows.length===1,conflict:rows.length>1,instructor:rows.length===1?rows[0]:null});return teacherForm(false,true);}
  if(method!=='POST')return json({error:'method'},405);
  if(request.headers.get('origin')!==url.origin)return json({error:'origin'},403);
  const b=await request.json().catch(()=>({})),name=String(b.name||'').trim();if(!name||name.length>80||/[\x00-\x1f]/.test(name))return json({error:'教官名を確認してください'},400);
  try{
   const existing=(await env.DB.prepare('SELECT id,name,instructor_rank FROM instructors WHERE discord_user_id=?').bind(did).all()).results||[];
   if(existing.length>1)return json({error:'Discord連携が重複しています。管理者による確認が必要です'},409);
   if(existing.length===1)return json({ok:true,already_registered:true,instructor:existing[0]});
   const same=(await env.DB.prepare('SELECT id,discord_user_id FROM instructors WHERE name=? COLLATE NOCASE').bind(name).all()).results||[];
   if(same.length>1)return json({error:'同名の教官が複数存在します。教官一覧を確認してください'},409);
   if(same.length===1){
    if(same[0].discord_user_id)return json({error:'同名の教官は別のDiscordアカウントに連携済みです'},409);
    if(b.relink!==true)return json({error:'既存の未連携教官が見つかりました。本人の記録であることを確認して引き継いでください',relink_required:true},409);
    await env.DB.prepare('UPDATE instructors SET discord_user_id=? WHERE id=? AND discord_user_id IS NULL AND NOT EXISTS (SELECT 1 FROM instructors WHERE discord_user_id=?)').bind(did,same[0].id,did).run();
   }else{
   await env.DB.prepare("INSERT INTO instructors(name,instructor_rank,discord_user_id) SELECT ?,'教官',? WHERE NOT EXISTS (SELECT 1 FROM instructors WHERE discord_user_id=? OR name=? COLLATE NOCASE)").bind(name,did,did,name).run();
   }
   const saved=(await env.DB.prepare('SELECT id,name,instructor_rank FROM instructors WHERE discord_user_id=?').bind(did).all()).results||[];
   if(saved.length!==1)return json({error:'登録を確認できません。同名の教官が存在する場合は既存教官を確認してください'},409);
   return json({ok:true,instructor:saved[0]});
  }catch(e){return json({error:'教官登録に失敗しました'},409);}
 }
 if(path==='/teacher/register'||path==='/teacher/profile'){
  await teacherRegistrationSchema(env);const reg=path.endsWith('/register');let discordId;
  if(reg){const m=(request.headers.get('cookie')||'').match(/(?:^|;\s*)teacher_registration=([a-f0-9]{64})/);if(!m)return json({error:'Discordで再認証してください'},401);const ticket=await env.DB.prepare('SELECT discord_id FROM teacher_registration_tokens WHERE token_hash=? AND expires_at>?').bind(await adminDigest(m[1]),Date.now()).first();if(!ticket)return json({error:'Discordで再認証してください'},401);discordId=ticket.discord_id;}else{const a=await getAdminAccount();const linked=a?.role==='owner'?await env.DB.prepare('SELECT discord_user_id FROM admin_accounts WHERE id=? AND active=1').bind(a.id).first():a;if(!linked?.discord_user_id)return json({error:'教官としてログインしてください'},401);discordId=linked.discord_user_id;}
  if(method==='GET')return teacherForm(reg);if(method!=='POST')return json({error:'method'},405);
  if(request.headers.get('origin')!==url.origin)return json({error:'origin'},403);
  const b=await request.json().catch(()=>({})),name=String(b.name||'').trim();if(!name||name.length>80||/[\x00-\x1f]/.test(name))return json({error:'教官名を確認してください'},400);
  const rows=(await env.DB.prepare('SELECT id,name FROM instructors WHERE discord_user_id=?').bind(discordId).all()).results||[];
  if(reg){if(rows.length)return json({error:'登録済みです'},409);await env.DB.batch([env.DB.prepare("INSERT OR IGNORE INTO admin_accounts(username,display_name,role,salt,password_hash,active,discord_user_id) VALUES(?,?,'manager','discord-only','disabled',0,?)").bind('discord_'+discordId,name,discordId),env.DB.prepare('INSERT INTO teacher_registration_requests VALUES(?,?) ON CONFLICT(discord_id) DO UPDATE SET name=excluded.name').bind(discordId,name)]);return json({ok:true});}
  if(rows.length!==1)return json({error:'教官連携を確認してください'},409);const i=rows[0];if(i.name===name)return json({ok:true});
  if(await env.DB.prepare('SELECT id FROM instructors WHERE name=? COLLATE NOCASE AND id<>?').bind(name,i.id).first())return json({error:'同じ教官名が存在します'},409);
  const stmts=[env.DB.prepare('UPDATE instructors SET name=? WHERE id=? AND name=?').bind(name,i.id,i.name),env.DB.prepare('UPDATE admin_accounts SET display_name=? WHERE discord_user_id=?').bind(name,discordId),env.DB.prepare('INSERT INTO teacher_name_history(instructor_id,old_name,new_name) VALUES(?,?,?)').bind(i.id,i.name,name)];
  const tables=(await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all()).results||[];
  for(const t of tables){if(!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(t.name)||t.name==='instructors')continue;const cols=(await env.DB.prepare('PRAGMA table_info('+t.name+')').all()).results||[];for(const c of cols){if(['assigned_instructor','instructor_name','instructor'].includes(c.name))stmts.push(env.DB.prepare('UPDATE '+t.name+' SET '+c.name+'=? WHERE '+c.name+'=? COLLATE NOCASE').bind(name,i.name));}}
  try{await env.DB.batch(stmts);return json({ok:true});}catch(e){return json({error:'名前を変更できませんでした。重複する記録を確認してください'},409);}
 }
 const getAdminRole=async()=>{const account=await getAdminAccount();return account?.role||null};
 const isAdmin=async()=>Boolean(await getAdminRole());
 const isOwnerAdmin=async()=>await getAdminRole()==="owner";
 if(path==="/admin/written-exam"||path==="/trainee/written-exam"||path.startsWith("/api/admin/written-exam/")||path.startsWith("/api/trainee/written-exam/"))return await writtenExamRoute326(request,env,path,method,getAdminAccount);
 if(/^\/(?:api\/)?(?:admin\/)?video-manual(?:\/|$)/.test(path)){try{return await videoManual(request,env,path,method,await isOwnerAdmin(),await isAdmin());}catch(e){console.error('video manual',String(e));return json({error:'動画マニュアルの処理に失敗しました'},500);}}
 if(path==="/api/maintenance" && method==="GET"){
   return json(await getMaintenanceState(env));
 }


 // Maintenance is enforced centrally before routing (v3.24.0).

 if(path==="/api/auth/discord/config" && method==="GET"){
   return json({enabled:discordConfigured(env)});
 }

 if(path==="/auth/discord" && method==="GET"){
   if(!discordConfigured(env))return new Response("Discord login is not configured",{status:503});
   const role="trainee";
   const state=randomToken(18);
   const authorize=new URL("https://discord.com/oauth2/authorize");
   authorize.searchParams.set("client_id",env.DISCORD_CLIENT_ID);
   authorize.searchParams.set("response_type","code");
   authorize.searchParams.set("redirect_uri",discordRedirectUri(request));
   authorize.searchParams.set("scope","identify");
   authorize.searchParams.set("state",state);
   return new Response(null,{status:302,headers:{
     location:authorize.toString(),
     "set-cookie":"discord_oauth_state="+encodeURIComponent(state+"."+role)+"; Max-Age=600; HttpOnly; Secure; SameSite=Lax; Path=/"
   }});
 }

 if(path==="/auth/discord/callback" && method==="GET"){
   if(!discordConfigured(env))return new Response("Discord login is not configured",{status:503});
   const codeValue=url.searchParams.get("code")||"";
   const state=url.searchParams.get("state")||"";
   const saved=cookieValue(request,"discord_oauth_state");
   const parts=saved.split(".");
   const savedState=parts[0]||"";
   const role="trainee";
   if(!codeValue||!state||!savedState||state!==savedState)return new Response("Invalid Discord OAuth state",{status:400});
   try{
     const accessToken=await discordExchangeCode(request,env,codeValue);
     const du=await discordCurrentUser(accessToken);

     await ensureTraineeProfiles(env);
     let p=await env.DB.prepare("SELECT id,player_name,login_name,discord_id,affiliation,rank,retired_at FROM trainee_profiles WHERE discord_user_id=?").bind(String(du.id)).first();
     if(!p){
       const loginName="discord:"+String(du.id);
       const r=await env.DB.prepare("INSERT INTO trainee_profiles(player_name,discord_id,login_name,discord_user_id,affiliation,rank,password_hash,password_salt) VALUES(?,?,?,?,?,?,?,?)")
         .bind("",String(du.id),loginName,String(du.id),"","","","").run();
       p={id:Number(r.meta?.last_row_id||0),player_name:"",login_name:loginName,discord_id:String(du.id),affiliation:"",rank:""};
     }
     if(p.retired_at)return new Response(`<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>利用権限停止 | LOMITA POLICE</title><style>*{box-sizing:border-box}body{margin:0;background:#f1f4f8;color:#172b45;font-family:system-ui,sans-serif}header{background:#142b49;color:white;padding:22px}header small{color:#d9bd78;letter-spacing:2px}header h1{font-size:21px;margin:5px 0 0}main{max-width:480px;margin:32px auto;padding:0 16px}article{background:white;border-radius:14px;padding:28px 22px;text-align:center;box-shadow:0 3px 16px #142b4910}.symbol{width:68px;height:68px;margin:auto;background:#fcebea;border-radius:50%;display:grid;place-items:center;color:#b42318}h2{font-size:24px;margin:18px 0 12px}.status{display:inline-block;background:#fcebea;color:#b42318;padding:5px 14px;border-radius:20px;font-weight:bold}p{font-size:14px;line-height:1.8;color:#475569}hr{border:0;border-top:1px solid #e2e8f0;margin:22px 0}a{display:block;background:#142b49;color:white;text-decoration:none;padding:14px;border-radius:8px;font-weight:bold;margin:24px 0 14px}footer,article small{color:#64748b;font-size:12px}footer{text-align:center;margin-top:20px}</style></head><body><header><small>LOMITA POLICE</small><h1>研修管理本部</h1></header><main><article><div class="symbol"><svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m8 8 8 8m0-8-8 8"/></svg></div><h2>利用権限停止</h2><span class="status">退職済み</span><p>現在、研修予約システムの利用権限が停止されています。</p><hr><p>復職や登録状況に関するお問い合わせは、研修管理本部までご連絡ください。</p><a href="/">トップページへ戻る</a><small>ACCESS DENIED / 403</small></article><footer>LOMITA POLICE｜Version ${APP_VERSION}</footer></main></body></html>`,{status:403,headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store"}});
     const traineeCookie=await createTraineeSessionCookie(env,p.id);
     return new Response(null,{status:302,headers:{location:"/trainee","set-cookie":traineeCookie}});
   }catch(e){
     return new Response("Discordログインに失敗しました: "+String(e?.message||e),{status:500,headers:{"content-type":"text/plain; charset=utf-8"}});
   }
 }



 if(path==="/" && method==="GET") return html("研修予約システム",LANDING_BODY,"");
 if(path==="/trainee" && method==="GET") return html("研修生ページ",PUBLIC_BODY,PUBLIC_SCRIPT);
 if(path==="/admin" && method==="GET") {
   const owner=await isOwnerAdmin();
   const body=owner?ADMIN_BODY:ADMIN_BODY.replace(/<button id="siteManageButton"[^>]*>[^<]*<\/button>/,'').replace(/<div id="manageModal"[\s\S]*?(?=<div id="trainingModal")/,'');
   const response=html("研修管理",body,ADMIN_SCRIPT);
   response.headers.set('cache-control','private, no-store');
   response.headers.set('vary','Cookie');
   return response;
 }

 // The configured training title is the source of truth for trainee-facing subject names.
 // Never overwrite trainings.title from training_programs.name.
 if(path==="/api/trainings" && method==="GET"){
   await runExpiredPendingReservations(env);
   try{
     await ensureTrainingPrograms(env);
     const profile=await getTraineeSession(request,env);
     if(!profile)return json({error:"ログインが必要です"},401);
     const key=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();

     const {results:programs}=await env.DB.prepare("SELECT p.id,p.training_id,COALESCE(t.title,p.name) AS title,COALESCE(NULLIF(t.description,''),p.description) AS description FROM training_programs p LEFT JOIN trainings t ON t.id=p.training_id WHERE COALESCE(p.active,1)=1 ORDER BY COALESCE(p.sort_order,0),p.id").all();
     const {results:history}=await env.DB.prepare("SELECT training_id,status FROM reservations WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?)) ORDER BY id DESC").bind(key).all();

     const latestByTraining=new Map();
     for(const h of (history||[])){const tid=Number(h.training_id);if(!latestByTraining.has(tid))latestByTraining.set(tid,String(h.status||""))}
     for(const p of (programs||[])){
       const tid=Number(p.training_id||0);
       const status=tid?(latestByTraining.get(tid)||""):"";
       if(status==="completed")continue;

       if(isOrientationTitle(p.title)){
         return json([{id:tid,title:p.title,description:p.description,current_status:"orientation_waiting",already_applied:true,manual_only:true}]);
       }

       // An active program without a training link is NOT completed.
       // Surface it as preparation-needed instead of saying all training is finished.
       if(!tid){
         return json([{id:0,title:p.title,description:p.description,current_status:"setup_required",already_applied:true,setup_required:true}]);
       }

       if(status==="pending"||status==="reserved")return json([{id:tid,title:p.title,description:p.description,current_status:status,already_applied:true}]);
       return json([{id:tid,title:p.title,description:p.description,current_status:status,already_applied:false}]);
     }
     return json([]);
   }catch(e){
     return json({error:"研修を取得できませんでした",detail:String(e?.message||e)},500);
   }
 }


 if(path==="/api/trainee/session" && method==="GET"){
   const p=await getTraineeSession(request,env);
   if(!p)return json({error:"ログインが必要です"},401);
   return json({ok:true,profile:p});
 }

 if(path==="/api/trainee/logout" && method==="POST"){
   return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json; charset=utf-8","set-cookie":"lomita_trainee=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/"}});
 }

 if(path==="/api/trainee/surveys/pending" && method==="GET"){
   const trainee=await getTraineeSession(request,env);
   if(!trainee)return json({error:"ログインが必要です"},401);
   await ensureTrainingSurveys(env);
   const did=String(trainee.discord_id||trainee.login_name||"").trim();
   const q=await env.DB.prepare(`
     SELECT r.id reservation_id,r.training_id,COALESCE(t.title,'研修') training_title,
            COALESCE(r.assigned_instructor,'') assigned_instructor
     FROM reservations r
     LEFT JOIN trainings t ON t.id=r.training_id
     LEFT JOIN training_surveys s ON s.reservation_id=r.id
     WHERE r.status='completed'
       AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
       AND s.id IS NULL
       AND COALESCE(r.note,'')<>'途中参加による既修了認定' AND COALESCE(t.title,'')<>'オリエンテーション'
     ORDER BY r.id DESC
   `).bind(did).all();
   const questions=await env.DB.prepare("SELECT id,label FROM survey_questions WHERE active=1 ORDER BY id").all();
   return json({ok:true,rows:q?.results||[],questions:questions.results||[]});
 }

 if(path==="/api/trainee/surveys" && method==="POST"){
   const trainee=await getTraineeSession(request,env);
   if(!trainee)return json({error:"ログインが必要です"},401);
   await ensureTrainingSurveys(env);
   const b=await request.json().catch(()=>({}));
   const rid=Number(b.reservation_id||0);
   const ir=Number(b.instructor_rating||0), cr=Number(b.content_rating||0),
         dr=Number(b.difficulty_rating||0), sr=Number(b.satisfaction_rating||0);
   const comment=String(b.comment||"").trim().slice(0,1000);
   if(!rid)return json({error:"対象研修が不正です"},400);
   if([ir,cr,dr,sr].some(v=>!Number.isInteger(v)||v<1||v>5))
     return json({error:"評価はすべて1〜5で回答してください"},400);
   if(!comment)return json({error:"自由コメントも必須です"},400);

   const did=String(trainee.discord_id||trainee.login_name||"").trim();
   const row=await env.DB.prepare(`
     SELECT r.id,r.training_id,r.player_name,r.assigned_instructor,COALESCE(t.title,'研修') training_title
     FROM reservations r LEFT JOIN trainings t ON t.id=r.training_id
     WHERE r.id=? AND r.status='completed'
       AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
       AND COALESCE(r.note,'')<>'途中参加による既修了認定' AND COALESCE(t.title,'')<>'オリエンテーション'
     LIMIT 1
   `).bind(rid,did).first();
   if(!row)return json({error:"回答対象が見つかりません"},404);

   const questions=await env.DB.prepare("SELECT id,label FROM survey_questions WHERE active=1 ORDER BY id").all();
   const extra=(questions.results||[]).map(q=>({id:q.id,label:q.label,rating:Number(b.extra?.[q.id]||0)}));
   if(extra.some(q=>!Number.isInteger(q.rating)||q.rating<1||q.rating>5))return json({error:"追加設問にも回答してください"},400);
   try{
     await env.DB.prepare(`
       INSERT INTO training_surveys(
         reservation_id,discord_id,player_name,training_id,training_title,assigned_instructor,
         instructor_rating,content_rating,difficulty_rating,satisfaction_rating,comment,created_at,extra_answers
       ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
     `).bind(rid,did,String(row.player_name||""),Number(row.training_id||0),
       String(row.training_title||"研修"),String(row.assigned_instructor||""),
       ir,cr,dr,sr,comment,new Date().toISOString(),JSON.stringify([{id:0,label:"研修の進行速度は適切でしたか？",rating:dr},...extra])).run();
   }catch(err){
     if(String(err).includes("UNIQUE"))return json({error:"この研修は回答済みです"},409);
     return json({error:"アンケートを保存できませんでした",detail:String(err?.message||err)},500);
   }
   return json({ok:true});
 }

 if(path==="/api/trainee/survey-gate" && method==="GET"){
   const trainee=await getTraineeSession(request,env);
   if(!trainee)return json({error:"ログインが必要です"},401);
   const gate=await getBlockingSurveyForTrainee(
     env,
     String(trainee.discord_id||trainee.login_name||"")
   );
   return json({
     ok:true,
     blocked:!!gate,
     reservation_id:Number(gate?.reservation_id||0),
     training_title:String(gate?.training_title||"")
   });
 }

 if(path==="/api/trainee/progress" && method==="GET"){
   // 研修生画面でも期限超過を即時反映
   await runExpiredPendingReservations(env);
   await ensureTrainingPrograms(env);
   await ensureReservationInstructor(env);
   await ensureReservationNotifications(env);
   let profile=await getTraineeSession(request,env);
   if(!profile)return json({error:"ログインが必要です"},401);

   await resetExpiredTrainingCycles(env,Number(profile.id||0));
   profile=await getTraineeSession(request,env);

   const key=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();

   const q=await env.DB.prepare(`
     SELECT
       p.id AS program_id,
       p.training_id,
       COALESCE(t.title,p.name) AS title,
       COALESCE(NULLIF(t.description,''),p.description,'') AS description,
       COALESCE((
         SELECT r.status
         FROM reservations r
         WHERE r.training_id=p.training_id
           AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
           AND r.status='completed'
         ORDER BY r.id DESC
         LIMIT 1
       ),'') AS status,
       COALESCE((
         SELECT r.assigned_instructor
         FROM reservations r
         WHERE r.training_id=p.training_id
           AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
           AND r.status='completed'
         ORDER BY r.id DESC
         LIMIT 1
       ),'') AS assigned_instructor,
       COALESCE((
         SELECT COALESCE(NULLIF(r.completed_at,''),r.confirmed_date,'')
         FROM reservations r
         WHERE r.training_id=p.training_id
           AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
           AND r.status='completed'
         ORDER BY r.id DESC
         LIMIT 1
       ),'') AS completed_date,
       COALESCE((
         SELECT r.id
         FROM reservations r
         WHERE r.training_id=p.training_id
           AND lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
           AND r.status='completed'
         ORDER BY r.id DESC
         LIMIT 1
       ),0) AS completion_reservation_id
     FROM training_programs p
     JOIN trainings t ON t.id=p.training_id
     WHERE COALESCE(p.active,1)=1
     ORDER BY COALESCE(p.sort_order,0),p.id
   `).bind(key,key,key,key).all();

   const programs=Array.isArray(q?.results)?q.results:[];
   const completedCount=programs.filter(x=>x.status==="completed").length;
   const allCompleted=programs.length>0 && completedCount===programs.length;
   let allCompletedAt="";
   if(allCompleted){
     const refreshed=await refreshTraineeFullCompletion(env,Number(profile.id));
     allCompletedAt=String(refreshed.date||"");
   }
   const cycle=await getTraineeCycleInfo(env,profile);
   return json({
     programs,
     all_completed:allCompleted,
     all_completed_at:allCompletedAt,
     cycle:{
       started:!!cycle.started,
       start_date:String(cycle.start_date||""),
       deadline_date:String(cycle.deadline_date||""),
       days_remaining:cycle.days_remaining===null?null:Number(cycle.days_remaining),
       limit_days:30
     }
   });
 }

 if(path==="/api/trainee/profile" && method==="PUT"){
   await ensureTraineeProfiles(env);
   const profile=await getTraineeSession(request,env);
   if(!profile)return json({error:"ログインが必要です"},401);

   const b=await request.json().catch(()=>({}));
   const playerName=String(b.player_name||"").trim();
   if(!playerName)return json({error:"プレイヤー名を入力してください"},400);
   if(playerName.length>40)return json({error:"プレイヤー名は40文字以内で入力してください"},400);

   await env.DB.prepare(`
     UPDATE trainee_profiles
     SET player_name=?,updated_at=CURRENT_TIMESTAMP
     WHERE id=?
   `).bind(playerName,Number(profile.id)).run();

   const key=String(profile.discord_id||profile.login_name||"").trim();
   if(key){
     try{
       await env.DB.prepare(`
         UPDATE reservations
         SET player_name=?
         WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
       `).bind(playerName,key).run();
     }catch(_){}
   }

   const updated=await env.DB.prepare(
     "SELECT id,player_name,discord_id,login_name,discord_user_id,affiliation,rank,created_at,updated_at FROM trainee_profiles WHERE id=?"
   ).bind(Number(profile.id)).first();

   return json({ok:true,profile:updated});
 }

 if(path==="/api/trainee/profile" && method==="GET"){
   await ensureWrittenExam326(env);
   await ensureReservationInstructor(env);
   await ensureReservationPreferredSchedule(env);
   let profile=await getTraineeSession(request,env);
   if(!profile)return json({error:"ログインが必要です"},401);

   await resetExpiredTrainingCycles(env,Number(profile.id||0));
   profile=await getTraineeSession(request,env);

   const key=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();
   const q=await env.DB.prepare("SELECT r.id,r.training_id,r.player_name,r.discord_id,r.affiliation,r.note,r.status,r.assigned_instructor,r.preferred_date,r.preferred_time,r.preferred_date2,r.preferred_time2,r.preferred_date3,r.preferred_time3,r.confirmed_date,r.confirmed_time,r.confirmed_preference,r.created_at,t.title,w.status AS written_status FROM reservations r JOIN trainings t ON t.id=r.training_id LEFT JOIN written_exam_attempts326 w ON w.reservation_id=r.id WHERE lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?)) ORDER BY r.id DESC").bind(key).all();
   const results=Array.isArray(q?.results)?q.results:[];
   const stats={pending:0,reserved:0,completed:0,retake:0,absent:0,cancelled:0};
   for(const x of results)if(stats[x.status]!==undefined)stats[x.status]++;
   return json({profile,stats,history:results,written_exam_enabled:(await writtenExamSettings326(env)).config.enabled===true,violation_exam_enabled:(await writtenExamSettings326(env,"violation")).config.enabled===true,academic_exam_enabled:(await writtenExamSettings326(env,"academic")).config.enabled===true});
 }
 if(path==="/api/reservations" && method==="POST"){
   const surveyGateTrainee=await getTraineeSession(request,env);
   if(!surveyGateTrainee)return json({error:"ログインが必要です"},401);
   const surveyGate=await getBlockingSurveyForTrainee(
     env,
     String(surveyGateTrainee.discord_id||surveyGateTrainee.login_name||"")
   );
   if(surveyGate){
     return json({
       error:"前回研修のアンケート回答後に次の研修を申請できます",
       code:"survey_required",
       reservation_id:Number(surveyGate.reservation_id||0),
       training_title:String(surveyGate.training_title||"前回研修")
     },409);
   }

   await ensureReservationPreferredSchedule(env);
   const profile=await getTraineeSession(request,env);
   if(!profile)return json({error:"ログインが必要です"},401);
   const b=await request.json().catch(()=>({}));
   if(b.policy_agreed!==true)return json({error:"研修ポリシーへの同意が必要です"},400);
   const trainingId=Number(b.training_id);
   if(!trainingId)return json({error:"研修が選択されていません"},400);
   const preferredDate=String(b.preferred_date||"").trim(), preferredTime=String(b.preferred_time||"").trim();
   const preferredDate2=String(b.preferred_date2||"").trim(), preferredTime2=String(b.preferred_time2||"").trim();
   const preferredDate3=String(b.preferred_date3||"").trim(), preferredTime3=String(b.preferred_time3||"").trim();
   if(!/^\d{4}-\d{2}-\d{2}$/.test(preferredDate)||!/^\d{2}:\d{2}$/.test(preferredTime))return json({error:"第1希望の日時は必ず入力してください"},400);
   if((preferredDate2||preferredTime2)&&(!/^\d{4}-\d{2}-\d{2}$/.test(preferredDate2)||!/^\d{2}:\d{2}$/.test(preferredTime2)))return json({error:"第2希望は日付と時間を両方入力してください"},400);
   if((preferredDate3||preferredTime3)&&(!/^\d{4}-\d{2}-\d{2}$/.test(preferredDate3)||!/^\d{2}:\d{2}$/.test(preferredTime3)))return json({error:"第3希望は日付と時間を両方入力してください"},400);

   const firstRegisteredOptions=await getPublicAvailabilityOptions(env,preferredDate);
   const firstPreferenceRegistered=firstRegisteredOptions.includes(preferredTime);

   const key=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();
   await ensureTrainingRankRequirements(env);
   let t=await env.DB.prepare("SELECT id,title,COALESCE(min_instructor_rank,'教官') AS min_instructor_rank FROM trainings WHERE id=?").bind(trainingId).first();
   if(!t){
     await ensureTrainingPrograms(env);
     t=await env.DB.prepare("SELECT id,title,COALESCE(min_instructor_rank,'教官') AS min_instructor_rank FROM trainings WHERE id=?").bind(trainingId).first();
   }
   if(!t)return json({error:"研修情報を更新しました。画面を再読み込みして、もう一度申請してください。"},409);
   if(isOrientationTitle(t.title))return json({error:"オリエンテーションは管理者が受講済みを登録します"},400);
   const dup=await env.DB.prepare("SELECT id,status FROM reservations WHERE training_id=? AND lower(trim(COALESCE(discord_id,'')))=lower(trim(?)) AND status IN ('pending','reserved','completed') ORDER BY id DESC LIMIT 1").bind(trainingId,key).first();
   if(dup)return json({error:dup.status==="completed"?"この研修は受講済みです":"すでに申請済みです"},409);

   const note=String(b.note||"").trim();
   const insertResult=await env.DB.prepare("INSERT INTO reservations(training_id,player_name,discord_id,affiliation,note,status,preferred_date,preferred_time,preferred_date2,preferred_time2,preferred_date3,preferred_time3) VALUES(?,?,?,?,?,'pending',?,?,?,?,?,?)").bind(trainingId,profile.player_name,key,"",note,preferredDate,preferredTime,preferredDate2,preferredTime2,preferredDate3,preferredTime3).run();

   const reservationId=Number(insertResult.meta?.last_row_id||0);
   const candidates=firstPreferenceRegistered
     ? await getAvailableInstructorsForDateTime(env,preferredDate,preferredTime,t.min_instructor_rank||"教官")
     : [];

   let assignment_mode=firstPreferenceRegistered?"manual":"outside_availability";
   let assigned_instructor="";

   if(candidates.length===1 && reservationId){
     assigned_instructor=candidates[0];
     assignment_mode="auto_single";
     await ensureReservationInstructor(env);
     await env.DB.prepare(`
       UPDATE reservations
       SET status='reserved',
           assigned_instructor=?,
           confirmed_date=?,
           confirmed_time=?,
           confirmed_preference=1
       WHERE id=?
     `).bind(assigned_instructor,preferredDate,preferredTime,reservationId).run();
   }else if(candidates.length>1 && reservationId){
     assignment_mode="discord_accept";
     await announceInstructorAcceptanceRequest(env,{
       reservation_id:reservationId,
       training_title:String(t.title||"研修"),
       player_name:profile.player_name,
       date:preferredDate,
       time:preferredTime,
       candidates
     });
   }else if(!firstPreferenceRegistered && reservationId){
     await announceOutsideAvailabilityRequest(env,{
       reservation_id:reservationId,
       training_title:String(t.title||"研修"),
       player_name:profile.player_name,
       date:preferredDate,
       time:preferredTime,
       note
     });
   }

   await sendTrainingApplicationDiscordNotification(env,{
     training_title:String(t.title||"研修"),
     player_name:profile.player_name,
     preferred_date:preferredDate,
     preferred_time:preferredTime,
     preferred_date2:preferredDate2,
     preferred_time2:preferredTime2,
     preferred_date3:preferredDate3,
     preferred_time3:preferredTime3,
     note
   });

   return json({
     ok:true,
     reservation_id:reservationId,
     assignment_mode,
     assigned_instructor,
     candidates
   },201);
 }

 if(path==='/api/admin/discord/claim-owner' && method==='POST'){
   await ensureDiscordAdmins(env);
   const ownerCount=await env.DB.prepare("SELECT COUNT(*) n FROM admin_accounts WHERE role='owner' AND active=1").first();
   if(Number(ownerCount?.n||0)>0)return json({error:'システム管理者が既にいます。管理者に承認を依頼してください。'},409);
   const b=await request.json().catch(()=>({}));
   if(!adminPass||String(b.legacy_password||'')!==adminPass)return json({error:'従来の管理パスワードが違います'},401);
   const match=(request.headers.get('cookie')||'').match(/(?:^|;\s*)lomita_discord_claim=([a-f0-9]{64})/);
   if(!match)return json({error:'Discord認証をやり直してください'},401);
   const row=await env.DB.prepare('SELECT account_id FROM discord_owner_claims WHERE token_hash=? AND expires_at>?').bind(await adminDigest(match[1]),Date.now()).first();
   if(!row)return json({error:'Discord認証をやり直してください'},401);
   const account={id:row.account_id};
   await env.DB.prepare('DELETE FROM discord_owner_claims WHERE token_hash=?').bind(await adminDigest(match[1])).run();
   await env.DB.prepare("UPDATE admin_accounts SET role='owner',active=1 WHERE id=?").bind(account.id).run();
   return json({ok:true,message:'管理者登録が完了しました。Discordからログインしてください。'});
 }
 if(path==="/api/admin/setup" && method==="POST"){
   await ensureAdminAccounts(env);
   const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM admin_accounts').first();
   if(Number(count?.n||0)>0)return json({error:'already_configured'},409);
   const b=await request.json().catch(()=>({}));
   if(!adminPass || String(b.legacy_password||'')!==adminPass)return json({error:'unauthorized'},401);
   const username=String(b.username||'').trim(),password=String(b.password||'');
   if(!/^[a-zA-Z0-9_.-]{3,40}$/.test(username)||password.length<12||password.length>200)return json({error:'IDは英数字3〜40文字、パスワードは12文字以上で入力してください'},400);
   const salt=adminRandomHex(),hash=await adminPasswordHash(password,salt);
   try{await env.DB.prepare(`INSERT INTO admin_accounts(username,display_name,role,salt,password_hash) VALUES(?,?,'owner',?,?)`).bind(username,username,salt,hash).run()}catch(_){return json({error:'already_configured'},409)}
   return json({ok:true});
 }
 if(path==="/api/admin/login" && method==="POST"){
   await ensureAdminAccounts(env);
   const b=await request.json().catch(()=>({}));
   const username=String(b.username||'').trim(),password=String(b.password||'');
   const row=await env.DB.prepare('SELECT * FROM admin_accounts WHERE username=? AND active=1').bind(username).first();
   if(!row||row.role!=='owner'||!password||await adminPasswordHash(password,row.salt)!==row.password_hash)return json({error:'unauthorized'},401);
   const token=adminRandomHex(),expires=Date.now()+12*60*60*1000;
   await env.DB.prepare('INSERT INTO admin_login_sessions(token_hash,account_id,expires_at) VALUES(?,?,?)').bind(await adminDigest(token),row.id,expires).run();
   return new Response(JSON.stringify({ok:true,role:row.role}),{headers:{'content-type':'application/json','cache-control':'no-store','set-cookie':adminCookie(token,43200)}});
 }
 if(path==="/api/admin/logout" && method==="POST"){
   const match=(request.headers.get('cookie')||'').match(/(?:^|;\s*)lomita_admin_v2=([a-f0-9]{64})/);
   if(match){await ensureAdminAccounts(env);await env.DB.prepare('DELETE FROM admin_login_sessions WHERE token_hash=?').bind(await adminDigest(match[1])).run()}
   const im=(request.headers.get('cookie')||'').match(/(?:^|;\s*)lomita_instructor=([a-f0-9]{64})/);if(im){await ensureInstructorDiscord(env);await env.DB.prepare('DELETE FROM instructor_sessions WHERE token_hash=?').bind(await adminDigest(im[1])).run();}
   const headers=new Headers({'content-type':'application/json'});headers.append('set-cookie',adminCookie('',0));headers.append('set-cookie',instructorCookie('',0));return new Response(JSON.stringify({ok:true}),{headers});
 }
 const ownerOnlyRoute=/^\/api\/admin\/(?:accounts(?:\/|$)|maintenance|github(?:\/|$)|training-policy|discord-training-webhook(?:\/|$)|discord-bot(?:\/|$)|surveys(?:\/|$)|training-cycle-reset(?:\/|$)|expired-pending(?:\/|$)|orientation-announcement(?:\/|$)|pending-approval-announcement(?:\/|$)|discord-reminder[^/]*(?:\/|$)|instructors(?:\/|$)|instructor-availability\/(?:remind|missing)(?:\/|$))/;
 if(ownerOnlyRoute.test(path) && !(path==='/api/admin/instructors' && method==='GET') && !(await isOwnerAdmin()))return json({error:'forbidden'},403);
 if(path==="/api/admin/accounts" && method==="GET"){
   if(!(await isOwnerAdmin()))return json({error:'forbidden'},403);
   await teacherRegistrationSchema(env);
   const result=await env.DB.prepare("SELECT a.id,a.username,COALESCE((SELECT i.name FROM instructors i WHERE i.discord_user_id=a.discord_user_id),(SELECT r.name FROM teacher_registration_requests r WHERE r.discord_id=a.discord_user_id),a.display_name) display_name,a.role,CASE WHEN a.role='owner' THEN a.active ELSE (SELECT COUNT(*)=1 FROM instructors i WHERE i.discord_user_id=a.discord_user_id) END active,a.discord_user_id,EXISTS(SELECT 1 FROM teacher_registration_requests r WHERE r.discord_id=a.discord_user_id) AS registration_submitted,COALESCE((SELECT i.instructor_rank FROM instructors i WHERE i.discord_user_id=a.discord_user_id LIMIT 1),(SELECT i.instructor_rank FROM instructors i JOIN teacher_registration_requests rr ON i.name=rr.name COLLATE NOCASE WHERE rr.discord_id=a.discord_user_id AND i.discord_user_id IS NULL ORDER BY i.id LIMIT 1),'教官') AS instructor_rank FROM admin_accounts a ORDER BY a.id").all();
   const extra=await env.DB.prepare("SELECT -i.id id,i.name display_name,'instructor' role,1 active,i.discord_user_id,i.instructor_rank FROM instructors i WHERE i.discord_user_id IS NOT NULL AND (SELECT COUNT(*) FROM instructors x WHERE x.discord_user_id=i.discord_user_id)=1 AND NOT EXISTS(SELECT 1 FROM admin_accounts a WHERE a.discord_user_id=i.discord_user_id)").all();
   return json({accounts:[...(result.results||[]),...(extra.results||[])]});
 }
 if(path==="/api/admin/accounts" && method==="POST"){
   if(!(await isOwnerAdmin()))return json({error:'forbidden'},403);
   return json({error:'Discord連携で教官を登録してください'},400);
   const b=await request.json().catch(()=>({}));const username=String(b.username||'').trim(),password=String(b.password||''),name=String(b.display_name||username).trim();
   if(!/^[a-zA-Z0-9_.-]{3,40}$/.test(username)||password.length<12||password.length>200||!name||name.length>80||b.role!=='manager')return json({error:'入力内容を確認してください（パスワード12文字以上）'},400);
   const salt=adminRandomHex(),hash=await adminPasswordHash(password,salt);
   try{await env.DB.prepare('INSERT INTO admin_accounts(username,display_name,role,salt,password_hash) VALUES(?,?,?,?,?)').bind(username,name,b.role,salt,hash).run()}catch(_){return json({error:'IDが重複しています'},409)}
   return json({ok:true});
 }
 const accountAction=path.match(/^\/api\/admin\/accounts\/(\d+)\/(disable|enable|password|delete)$/);
 if(accountAction && method==="POST"){
   if(!(await isOwnerAdmin()))return json({error:'forbidden'},403);
   const id=Number(accountAction[1]),action=accountAction[2],current=await getAdminAccount();
   const target=await env.DB.prepare('SELECT id,role,active,discord_user_id FROM admin_accounts WHERE id=?').bind(id).first();
   if(!target)return json({error:'not_found'},404);
   if(action==='delete'){
     if(id===current.id || target.role==='owner')return json({error:'システム管理者・自分自身は削除できません'},403);
     await revokeInstructorIdentity(env,target.discord_user_id);
     await teacherRegistrationSchema(env);await env.DB.prepare("DELETE FROM teacher_registration_requests WHERE discord_id=?").bind(target.discord_user_id).run();await env.DB.prepare("DELETE FROM teacher_registration_tokens WHERE discord_id=?").bind(target.discord_user_id).run();
     await pkSchema(env);
     await env.DB.batch([
       env.DB.prepare("DELETE FROM passkey_challenges WHERE kind='admin' AND session_hash IN (SELECT token_hash FROM admin_login_sessions WHERE account_id=?)").bind(id),
       env.DB.prepare("DELETE FROM passkey_enrollment WHERE kind='admin' AND session_hash IN (SELECT token_hash FROM admin_login_sessions WHERE account_id=?)").bind(id),
       env.DB.prepare("DELETE FROM passkeys WHERE kind='admin' AND account_id=?").bind(id),
       env.DB.prepare('DELETE FROM discord_owner_claims WHERE account_id=?').bind(id),
       env.DB.prepare('DELETE FROM admin_login_sessions WHERE account_id=?').bind(id),
       env.DB.prepare("DELETE FROM admin_accounts WHERE id=? AND role<>'owner'").bind(id)
     ]);
     return json({ok:true});
   }
   if(action==='enable' && target.role!=='owner'){
     await teacherRegistrationSchema(env);const b=await request.json().catch(()=>({}));const rank=String(b.rank||'');if(!INSTRUCTOR_RANK_ORDER.includes(rank)||!target.discord_user_id)return json({error:'教官ランクを確認してください'},400);
     const req=await env.DB.prepare('SELECT name FROM teacher_registration_requests WHERE discord_id=?').bind(target.discord_user_id).first();if(!req)return json({error:'本人の教官用Discordログインが必要です。再ログインをお願いします'},400);
     try{const existing=await env.DB.prepare('SELECT id,discord_user_id FROM instructors WHERE name=? COLLATE NOCASE').bind(req.name).first();if(existing&&existing.discord_user_id)return json({error:'教官名が使用されています'},409);if(existing&&!b.relink)return json({error:'既存の未連携教官です。本人確認後に引継ぎを承認してください'},409);
     await env.DB.batch([existing?env.DB.prepare('UPDATE instructors SET discord_user_id=?,instructor_rank=? WHERE id=? AND discord_user_id IS NULL').bind(target.discord_user_id,rank,existing.id):env.DB.prepare('INSERT INTO instructors(name,instructor_rank,discord_user_id) VALUES(?,?,?)').bind(req.name,rank,target.discord_user_id),env.DB.prepare('UPDATE admin_accounts SET active=1,display_name=? WHERE id=?').bind(req.name,id),env.DB.prepare('DELETE FROM teacher_registration_requests WHERE discord_id=?').bind(target.discord_user_id)]);return json({ok:true});}catch(e){return json({error:'登録が重複しています'},409);}

   }
   if(action==='disable' && target.role!=='owner'){await revokeInstructorIdentity(env,target.discord_user_id);return json({ok:true});}
   if(action==='disable' && id===current.id)return json({error:'自分自身は無効化できません'},400);
   if(action==='disable' && target.role==='owner')return json({error:'システム管理者はこの画面から利用停止できません'},403);
   if(action==='password' && target.discord_user_id)return json({error:'Discordアカウントはパスワード再設定不要です'},400);
   if(action==='password'){
     const b=await request.json().catch(()=>({}));const password=String(b.password||'');if(password.length<12||password.length>200)return json({error:'パスワードは12文字以上'},400);
     const salt=adminRandomHex();await env.DB.prepare('UPDATE admin_accounts SET salt=?,password_hash=? WHERE id=?').bind(salt,await adminPasswordHash(password,salt),id).run();
   }else await env.DB.prepare('UPDATE admin_accounts SET active=? WHERE id=?').bind(action==='enable'?1:0,id).run();
   if(action!=='enable')await env.DB.prepare('DELETE FROM admin_login_sessions WHERE account_id=?').bind(id).run();
   return json({ok:true});
 }
 let traineeCancelMatch=path.match(/^\/api\/trainee\/reservations\/(\d+)\/cancel$/);
 if(traineeCancelMatch && method==="POST"){
   const profile=await getTraineeSession(request,env);
   if(!profile)return json({error:"ログインが必要です"},401);
   const key=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();
   const row=await env.DB.prepare("SELECT id,status FROM reservations WHERE id=? AND lower(trim(COALESCE(discord_id,'')))=lower(trim(?))").bind(Number(traineeCancelMatch[1]),key).first();
   if(!row)return json({error:"申請が見つかりません"},404);
   if(!["pending","reserved"].includes(row.status))return json({error:"この申請はキャンセルできません"},409);
   await env.DB.prepare("UPDATE reservations SET status='cancelled' WHERE id=?").bind(row.id).run();
   return json({ok:true});
 }

 if(path==="/api/admin/role" && method==="GET"){
   const role=await getAdminRole();
   if(!role)return json({error:"unauthorized"},401);
   return json({ok:true,role,can_github:role==="owner"});
 }

 if(path==="/api/admin/check") return (await isAdmin())?json({ok:true}):json({error:"unauthorized"},401);
 if(path.startsWith("/api/admin/") && !(await isAdmin())) return json({error:"unauthorized"},401);
 if(path==='/api/admin/exam321' && method==='GET'){
   await ensureExamAudit321(env);await ensureExamPassNotificationLog(env);await ensureReservationNotifications(env);
   const rows=(await env.DB.prepare(`SELECT r.id,r.player_name,r.assigned_instructor,r.exam_result,r.exam_score,r.status,t.title,n.sent_at,(SELECT actor FROM exam_audit321 a WHERE a.reservation_id=r.id AND a.new_result='pass' AND COALESCE(a.old_result,'')<>'pass' ORDER BY a.id DESC LIMIT 1) actor,(SELECT at FROM exam_audit321 a WHERE a.reservation_id=r.id AND a.new_result='pass' AND COALESCE(a.old_result,'')<>'pass' ORDER BY a.id DESC LIMIT 1) passed_at FROM reservations r JOIN trainings t ON t.id=r.training_id LEFT JOIN exam_pass_notification_log n ON n.reservation_id=r.id WHERE t.title LIKE '%本採用%' AND t.title LIKE '%試験%' AND r.exam_result IN ('pass','fail') ORDER BY r.id DESC`).all()).results||[];
   const audit=(await env.DB.prepare('SELECT * FROM exam_audit321 ORDER BY id DESC LIMIT 500').all()).results||[];
   return json({rows,audit});
 }

 if(path==="/api/admin/version-announcement" && method==="POST"){
   if((await getAdminRole())!=="owner")return json({error:"forbidden"},403);
   const result=await announceVersionUpdateIfNeeded(env);
   return json(result,result.ok===false?502:200);
 }

 if(path==="/api/admin/maintenance" && (method==="GET"||method==="POST")){
   const actor=await individualAdminSession(request,env);
   if(actor?.role!=='owner')return json({error:'forbidden'},403);
   if(method==='GET')return json(await getMaintenanceState(env));
   if(request.headers.get('origin')!==url.origin)return json({error:'origin'},403);
   const b=await request.json().catch(()=>({}));
   if(typeof b.enabled!=='boolean')return json({error:'enabled must be boolean'},400);
   const reason=String(b.reason||'').trim(),endAt=String(b.end_at||'');
   if(b.enabled&&(!reason||reason.length>300))return json({error:'公開する実施理由を1〜300文字で入力してください'},400);
   if(b.enabled&&endAt&&(!Number.isFinite(Date.parse(endAt))||Date.parse(endAt)<=Date.now()))return json({error:'終了予定は現在より後の日時を指定してください'},400);
   return json({ok:true,...await setMaintenanceState(env,b.enabled,reason,endAt?new Date(endAt).toISOString():'',actor)});
 }
 if(path==='/api/admin/system324' && (method==='GET'||method==='POST')){
   if(!(await isOwnerAdmin()))return json({error:'forbidden'},403);
   await ensureMaintenance324(env);
   if(method==='POST'){
     if(request.headers.get('origin')!==url.origin)return json({error:'origin'},403);
     const b=await request.json().catch(()=>({}));
     if(b.action==='cleanup')return json({deleted:await cleanupSessions324(env)});
     return json({error:'invalid action'},400);
   }
   const history=(await env.DB.prepare('SELECT * FROM maintenance_history324 ORDER BY id DESC LIMIT 30').all()).results||[];
   const errors=(await env.DB.prepare('SELECT * FROM system_errors324 ORDER BY id DESC LIMIT 50').all()).results||[];
   let backups;try{backups=await backupList324(env)}catch(e){backups={configured:!!env.BACKUPS,error:'取得失敗',items:[]}}
   return json({version:APP_VERSION,diagnostics:await diagnostics324(env),history,errors,backups});
 }

 if(path==="/api/admin/stats" && method==="GET"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);

   await ensureTraineeProfiles(env);
   await ensureReservationInstructor(env);
   await ensureReservationPreferredSchedule(env);
   await ensureReservationNotifications(env);
   await runExpiredPendingReservations(env);

   const jstNow=new Date(Date.now()+9*60*60*1000);
   const fmtDate=d=>{
     const y=d.getUTCFullYear();
     const m=String(d.getUTCMonth()+1).padStart(2,"0");
     const day=String(d.getUTCDate()).padStart(2,"0");
     return `${y}-${m}-${day}`;
   };
   const todayDate=fmtDate(jstNow);
   const hh=String(jstNow.getUTCHours()).padStart(2,"0");
   const mm=String(jstNow.getUTCMinutes()).padStart(2,"0");
   const nowJstText=todayDate+" "+hh+":"+mm;
   const daysToSunday=(7-jstNow.getUTCDay())%7;
   const weekEndDate=fmtDate(new Date(jstNow.getTime()+daysToSunday*24*60*60*1000));

   const today=await env.DB.prepare(
     "SELECT COUNT(*) c FROM reservations WHERE status='reserved' AND confirmed_date=?"
   ).bind(todayDate).first();
   const week=await env.DB.prepare(
     "SELECT COUNT(*) c FROM reservations WHERE status='reserved' AND confirmed_date>=? AND confirmed_date<=?"
   ).bind(todayDate,weekEndDate).first();
   const overdue=await env.DB.prepare(`
     SELECT COUNT(*) c
     FROM reservations
     WHERE status='reserved'
       AND trim(COALESCE(confirmed_date,''))<>''
       AND trim(COALESCE(confirmed_time,''))<>''
       AND (confirmed_date || ' ' || substr(confirmed_time,1,5)) < ?
   `).bind(nowJstText).first();
   const pending=await env.DB.prepare("SELECT COUNT(*) c FROM reservations WHERE status='pending'").first();
   const unassigned=await env.DB.prepare(
     "SELECT COUNT(*) c FROM reservations WHERE status='pending' AND trim(COALESCE(assigned_instructor,''))=''"
   ).first();
   const expired=await env.DB.prepare("SELECT COUNT(*) c FROM reservations WHERE status='expired'").first();
   const fullCompletedKeys=await getFullyCompletedTraineeKeys(env);

   const retakeRowsQ=await env.DB.prepare(`
     SELECT r.id,r.training_id,r.player_name,r.discord_id,COALESCE(rt.title,'') AS title
     FROM reservations r
     LEFT JOIN trainings rt ON rt.id=r.training_id
     WHERE r.status='retake'
     ORDER BY r.id ASC
   `).all();

   const completedRowsQ=await env.DB.prepare(`
     SELECT c.id,c.training_id,c.player_name,c.discord_id,COALESCE(ct.title,'') AS title
     FROM reservations c
     LEFT JOIN trainings ct ON ct.id=c.training_id
     WHERE c.status='completed'
     ORDER BY c.id ASC
   `).all();

   const samePersonStats=(a,b)=>{
     const ad=String(a?.discord_id||"").trim().toLowerCase();
     const bd=String(b?.discord_id||"").trim().toLowerCase();
     const an=String(a?.player_name||"").trim().toLowerCase();
     const bn=String(b?.player_name||"").trim().toLowerCase();
     return (!!ad&&!!bd&&ad===bd)|| (!!an&&!!bn&&an===bn);
   };

   const sameTrainingStats=(a,b)=>{
     const aid=Number(a?.training_id||0),bid=Number(b?.training_id||0);
     const at=String(a?.title||"").trim().toLowerCase();
     const bt=String(b?.title||"").trim().toLowerCase();
     return (!!aid&&!!bid&&aid===bid)|| (!!at&&!!bt&&at===bt);
   };

   const isFullyCompletedStats=(r)=>{
     const keys=[
       String(r?.discord_id||"").trim().toLowerCase(),
       String(r?.player_name||"").trim().toLowerCase()
     ].filter(Boolean);
     return keys.some(k=>fullCompletedKeys.has(k));
   };

   const unresolvedRetakes=(retakeRowsQ.results||[]).filter(r=>{
     if(isFullyCompletedStats(r))return false;
     return !(completedRowsQ.results||[]).some(c=>
       Number(c.id||0)>Number(r.id||0) &&
       samePersonStats(r,c) &&
       sameTrainingStats(r,c)
     );
   });

   const unresolvedRetakePeople=new Set();
   for(const r of unresolvedRetakes){
     const key=String(r.discord_id||r.player_name||"").trim().toLowerCase();
     if(key)unresolvedRetakePeople.add(key);
   }

   const retake={c:unresolvedRetakes.length};

   const trainees=await env.DB.prepare("SELECT COUNT(*) c FROM trainee_profiles").first();
   const fullCompleted=await env.DB.prepare(
     "SELECT COUNT(*) c FROM trainee_profiles WHERE trim(COALESCE(all_completed_at,''))<>''"
   ).first();
   const retakeTrainees={c:unresolvedRetakePeople.size};

   const orientationTraining=await getOrientationTraining(env);
   let orientationPendingCount=0;
   if(orientationTraining?.training_id){
     const orientationPending=await env.DB.prepare(`
       SELECT COUNT(*) c
       FROM trainee_profiles p
       WHERE NOT EXISTS (
         SELECT 1
         FROM reservations r
         WHERE r.training_id=?
           AND r.status='completed'
           AND lower(trim(COALESCE(r.discord_id,'')))=
               lower(trim(COALESCE(p.discord_id,p.login_name,p.player_name,'')))
       )
     `).bind(Number(orientationTraining.training_id)).first();
     orientationPendingCount=Number(orientationPending?.c||0);
   }

   const pendingCount=Number(pending?.c||0);
   const expiredCount=Number(expired?.c||0);
   const retakeCount=Number(retake?.c||0);
   const overdueCount=Number(overdue?.c||0);
   const traineeCount=Number(trainees?.c||0);
   const fullCount=Number(fullCompleted?.c||0);

   return json({
     today_date:todayDate,
     week_end:weekEndDate,
     today:Number(today?.c||0),
     week:Number(week?.c||0),
     overdue:overdueCount,
     needs_action:pendingCount+retakeCount+overdueCount,
     pending:pendingCount,
     unassigned:Number(unassigned?.c||0),
     expired:expiredCount,
     retake:retakeCount,
     trainees:traineeCount,
     in_progress:Math.max(0,traineeCount-fullCount),
     full_completed:fullCount,
     retake_trainees:Number(retakeTrainees?.c||0),
     orientation_pending:orientationPendingCount
   });
 }

 if(path==="/api/admin/training-start-options" && method==="GET"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   await ensureTrainingPrograms(env);
   const q=await env.DB.prepare(`
     SELECT p.id AS program_id,p.training_id,COALESCE(t.title,p.name) AS title,
            COALESCE(p.sort_order,0) AS sort_order
     FROM training_programs p
     JOIN trainings t ON t.id=p.training_id
     WHERE COALESCE(p.active,1)=1
     ORDER BY COALESCE(p.sort_order,0),p.id
   `).all();
   return json(Array.isArray(q?.results)?q.results:[]);
 }

 if(path==='/api/admin/stats318' && method==='GET'){const start=url.searchParams.get('start')||'2000-01-01',end=url.searchParams.get('end')||'2100-01-01';if(!/^\d{4}-\d{2}-\d{2}$/.test(start)||!/^\d{4}-\d{2}-\d{2}$/.test(end)||start>=end)return json({error:'invalid dates'},400);return json(await stats318(env,start,end));}
 if(path==='/api/admin/backup318' && method==='POST'){if(!(await isOwnerAdmin()))return json({error:'forbidden'},403);try{return json({key:await backup318(env,true)});}catch(e){return json({error:String(e)},503);}}
 if(path==='/api/admin/audit317' && method==='GET'){
   if(!(await isOwnerAdmin()))return json({error:'forbidden'},403);
   await ensureAudit317(env);const before=Number(url.searchParams.get('before')||0);
   const q=before>0?await env.DB.prepare('SELECT * FROM admin_audit317 WHERE id<? ORDER BY id DESC LIMIT 100').bind(before).all():await env.DB.prepare('SELECT * FROM admin_audit317 ORDER BY id DESC LIMIT 100').all();return json({rows:q.results||[]});
 }
 if(path==="/api/admin/graduates" && method==="GET"){
   return json(await graduateStats383(env));
 }
 if(path==="/api/admin/trainees" && method==="GET"){
   await ensureTraineeProfiles(env);
   await ensureTrainingPrograms(env);
   const {results:profiles}=await env.DB.prepare("SELECT id,player_name,login_name,discord_id,affiliation,rank,COALESCE(admin_memo,'') AS admin_memo,COALESCE(all_completed_at,'') AS all_completed_at,retired_at,retired_by,retired_reason FROM trainee_profiles ORDER BY player_name COLLATE NOCASE").all();
   const {results:programs}=await env.DB.prepare("SELECT p.training_id,p.name,p.sort_order,COALESCE(t.title,p.name) AS display_name FROM training_programs p LEFT JOIN trainings t ON t.id=p.training_id WHERE p.active=1 AND p.training_id IS NOT NULL ORDER BY p.sort_order,p.id").all();
   const out=[];
   for(const p of (profiles||[])){
     const key=String(p.discord_id||p.login_name||p.player_name||"").trim();
     const {results:hist}=await env.DB.prepare("SELECT id,training_id,status FROM reservations WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?)) ORDER BY id DESC").bind(key).all();
     const latest=new Map();
     for(const h of (hist||[])){if(!latest.has(Number(h.training_id)))latest.set(Number(h.training_id),h)}
     let completed=0,current="",current_training_id=0;
     for(const pr of (programs||[])){
       const h=latest.get(Number(pr.training_id));
       if(h?.status==="completed"){completed++;continue}
       current=pr.display_name||pr.name;
       current_training_id=Number(pr.training_id||0);
       break;
     }
     let pending=0,reserved=0,retake=0,absent=0,cancelled=0;
     for(const h of (hist||[])){
       if(h.status==="pending")pending++;
       else if(h.status==="reserved")reserved++;
       else if(h.status==="absent")absent++;
       else if(h.status==="cancelled")cancelled++;
     }
     // 再受講は「同じ研修の最新状態がretake」のものだけ数える。
     // 後から再申請して受講済みになった過去retakeは対象外。
     retake=[...latest.values()].filter(h=>String(h.status||"")==="retake").length;
     const totalPrograms=(programs||[]).length;
     const orientationProgram=(programs||[]).find(pr=>isOrientationTitle(pr.display_name||pr.name));
     const orientationRow=orientationProgram?latest.get(Number(orientationProgram.training_id)):null;
     const orientation_completed=!!(orientationRow && orientationRow.status==="completed");
     const full=await refreshTraineeFullCompletion(env,p.id);
     let cycle={started:false,all_completed:false,start_date:"",deadline_date:"",days_remaining:null,expired:false,limit_days:30};
     try{
       const c=await getTraineeCycleInfo(env,p);
       cycle={
         started:!!c.started,
         all_completed:!!c.all_completed,
         start_date:String(c.start_date||""),
         base_deadline_date:String(c.base_deadline_date||""),
         deadline_date:String(c.deadline_date||""),
         extension_days:Number(c.extension_days||0),
         days_remaining:c.days_remaining===null?null:Number(c.days_remaining),
         expired:!!c.expired,
         limit_days:30
       };
     }catch(_){}
     out.push({...p,total:(hist||[]).length,pending,reserved,retake,completed,absent,cancelled,orientation_completed,all_completed:full.completed,all_completed_at:full.date,progress_completed:completed,progress_total:totalPrograms,progress_percent:totalPrograms?Math.round(completed/totalPrograms*100):0,current_training:current,current_training_id,training_cycle:cycle});
   }
   return json(out);
 }

 const employmentMatch=path.match(/^\/api\/admin\/trainees\/(\d+)\/employment$/);
 if(employmentMatch&&method==="POST"){
   const actor=await individualAdminSession(request,env);
   if(actor?.role!=="owner")return json({error:"管理者権限が必要です"},403);
   if(request.headers.get("origin")!==url.origin)return json({error:"origin"},403);
   await ensureTraineeProfiles(env);
   const id=Number(employmentMatch[1]),b=await request.json().catch(()=>({}));
   const reason=String(b.reason||"").trim().slice(0,1000);
   if(typeof b.restore!=="boolean"||!reason)return json({error:"理由を入力してください"},400);
   const p=await env.DB.prepare("SELECT * FROM trainee_profiles WHERE id=?").bind(id).first();
   if(!p)return json({error:"研修生が見つかりません"},404);
   if(Boolean(p.retired_at)!==b.restore)return json({error:"在籍状態が変更されています"},409);
   const at=new Date().toISOString(),by=String(actor.display_name||actor.username||actor.id);
   await env.DB.prepare("CREATE TABLE IF NOT EXISTS trainee_employment_history(id INTEGER PRIMARY KEY AUTOINCREMENT,profile_id INTEGER NOT NULL,action TEXT NOT NULL,at TEXT NOT NULL,actor_id INTEGER NOT NULL,actor TEXT NOT NULL,reason TEXT NOT NULL)").run();
   const stmts=[env.DB.prepare("UPDATE trainee_profiles SET retired_at=?,retired_by=?,retired_reason=?,session_revoked_at=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND COALESCE(retired_at,'')=?").bind(b.restore?"":at,b.restore?"":by,b.restore?"":reason,Date.now(),id,p.retired_at||""),env.DB.prepare("INSERT INTO trainee_employment_history(profile_id,action,at,actor_id,actor,reason) SELECT ?,?,?,?,?,? WHERE changes()=1").bind(id,b.restore?"restore":"retire",at,actor.id,by,reason)];
   if(!b.restore){const key=String(p.discord_id||p.login_name||p.player_name||"").trim();if(key)stmts.push(env.DB.prepare("UPDATE reservations SET status='cancelled' WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?)) AND status IN ('pending','reserved') AND EXISTS(SELECT 1 FROM trainee_profiles WHERE id=? AND retired_at=?)").bind(key,id,at));}
   const results=await env.DB.batch(stmts);
   if(results[0].meta.changes!==1)return json({error:"在籍状態が変更されています"},409);
   return json({ok:true});
 }
 let traineeDeadlineExtendMatch=path.match(/^\/api\/admin\/trainees\/(\d+)\/extend-training-deadline$/);
 if(traineeDeadlineExtendMatch && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   await ensureTraineeProfiles(env);
   const profileId=Number(traineeDeadlineExtendMatch[1]);
   const profile=await env.DB.prepare(`SELECT id,player_name,login_name,discord_id FROM trainee_profiles WHERE id=?`).bind(profileId).first();
   if(!profile)return json({error:"研修生が見つかりません"},404);
   const cycle=await getTraineeCycleInfo(env,profile);
   if(!cycle.started)return json({error:"まだ30日研修期限が開始されていません"},409);
   if(cycle.all_completed)return json({error:"全研修修了済みのため延長できません"},409);
   const b=await request.json().catch(()=>({}));
   const days=Number(b.days||0);
   if(!Number.isInteger(days)||days<1||days>60)return json({error:"延長日数は1〜60日で指定してください"},400);
   const current=Number(cycle.extension_days||0);
   const total=current+days;
   await env.DB.prepare(`
     UPDATE trainee_profiles
     SET training_deadline_extension_days=?,training_deadline_extension_cycle=?,updated_at=CURRENT_TIMESTAMP
     WHERE id=?
   `).bind(total,String(cycle.start_date||""),profileId).run();
   const deadlineDate=addCalendarDaysYmd(String(cycle.start_date||""),30+total);
   return json({ok:true,days_added:days,extension_days:total,deadline_date:deadlineDate,discord_notification:false});
 }

 let traineeStartMatch=path.match(/^\/api\/admin\/trainees\/(\d+)\/start-training$/);
 if(traineeStartMatch && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   await ensureTraineeProfiles(env);
   await ensureTrainingPrograms(env);
   await ensureReservationInstructor(env);
   await ensureReservationPreferredSchedule(env);
   await ensureReservationNotifications(env);

   const profileId=Number(traineeStartMatch[1]);
   const profile=await env.DB.prepare(`
     SELECT id,player_name,login_name,discord_id,affiliation
     FROM trainee_profiles WHERE id=?
   `).bind(profileId).first();
   if(!profile)return json({error:"研修生が見つかりません"},404);

   const b=await request.json().catch(()=>({}));
   const startTrainingId=Number(b.start_training_id||0);
   const recognitionDate=String(b.recognition_date||"").trim();
   const recognitionInstructor=String(b.recognition_instructor||"").trim();

   if(!startTrainingId)return json({error:"開始する研修を選択してください"},400);
   if(!recognitionInstructor)return json({error:"認定担当教官を選択してください"},400);
   const validRecognitionInstructor=await env.DB.prepare(
     "SELECT id FROM instructors WHERE lower(trim(name))=lower(trim(?)) LIMIT 1"
   ).bind(recognitionInstructor).first();
   if(!validRecognitionInstructor)return json({error:"選択した担当教官が登録されていません"},400);
   if(recognitionDate && !/^\d{4}-\d{2}-\d{2}$/.test(recognitionDate)){
     return json({error:"認定日の形式が正しくありません"},400);
   }

   const q=await env.DB.prepare(`
     SELECT p.id AS program_id,p.training_id,COALESCE(t.title,p.name) AS title,
            COALESCE(p.sort_order,0) AS sort_order
     FROM training_programs p
     JOIN trainings t ON t.id=p.training_id
     WHERE COALESCE(p.active,1)=1
     ORDER BY COALESCE(p.sort_order,0),p.id
   `).all();
   const programs=Array.isArray(q?.results)?q.results:[];
   const startIndex=programs.findIndex(x=>Number(x.training_id)===startTrainingId);
   if(startIndex<0)return json({error:"選択した研修が見つかりません"},404);

   const key=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();
   const marker="途中参加による既修了認定";

   // Remove only previous transfer-recognition records.
   // Genuine completed records and ordinary history are preserved.
   await env.DB.prepare(`
     DELETE FROM reservations
     WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
       AND note=?
   `).bind(key,marker).run();

   let recognized=0;
   for(let i=0;i<startIndex;i++){
     const pr=programs[i];
     const already=await env.DB.prepare(`
       SELECT id FROM reservations
       WHERE training_id=?
         AND lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
         AND status='completed'
       ORDER BY id DESC LIMIT 1
     `).bind(Number(pr.training_id),key).first();

     if(already)continue;

     await env.DB.prepare(`
       INSERT INTO reservations(
         training_id,player_name,discord_id,affiliation,note,status,
         preferred_date,preferred_time,preferred_date2,preferred_time2,preferred_date3,preferred_time3,
         assigned_instructor,confirmed_date,confirmed_time,confirmed_preference,completed_at,
         exam_result,exam_score
       )
       VALUES(?,?,?,?,?,'completed','','','','','','',?,'','',0,?,'',NULL)
     `).bind(
       Number(pr.training_id),
       String(profile.player_name||"研修生"),
       key,
       String(profile.affiliation||""),
       marker,
       recognitionInstructor,
       recognitionDate
     ).run();
     recognized++;
   }

   await refreshTraineeFullCompletion(env,profileId);

   return json({
     ok:true,
     start_training_id:startTrainingId,
     start_training_title:String(programs[startIndex]?.title||""),
     recognized,
     recognition_date:recognitionDate,
     recognition_instructor:recognitionInstructor,
     dm_sent:false
   });
 }

 let traineeMemoMatch=path.match(/^\/api\/admin\/trainees\/(\d+)\/memo$/);
 if(traineeMemoMatch && method==="PUT"){
   await ensureTraineeProfiles(env);
   const b=await request.json().catch(()=>({}));
   const memo=String(b.memo||"").trim();
   if(memo.length>5000)return json({error:"管理メモが長すぎます"},400);
   await env.DB.prepare("UPDATE trainee_profiles SET admin_memo=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(memo,Number(traineeMemoMatch[1])).run();
   return json({ok:true});
 }

 let orientationMatch=path.match(/^\/api\/admin\/trainees\/(\d+)\/orientation$/);
 if(orientationMatch && method==="POST"){
   await ensureTraineeProfiles(env);
   await ensureTrainingPrograms(env);
   await ensureReservationInstructor(env);
   await ensureReservationPreferredSchedule(env);
   await ensureReservationNotifications(env);

   const profile=await env.DB.prepare("SELECT id,player_name,login_name,discord_id FROM trainee_profiles WHERE id=?")
     .bind(Number(orientationMatch[1])).first();
   if(!profile)return json({error:"研修生が見つかりません"},404);

   const orientation=await getOrientationTraining(env);
   if(!orientation?.training_id)return json({error:"オリエンテーションが登録されていません"},404);

   const b=await request.json().catch(()=>({}));
   const completed=b.completed===true;
   const assignedInstructor=String(b.assigned_instructor||"").trim();
   if(completed && !assignedInstructor)return json({error:"担当教官を選択してください"},400);
   if(completed){
     const validInstructor=await env.DB.prepare(
       "SELECT id FROM instructors WHERE lower(trim(name))=lower(trim(?)) LIMIT 1"
     ).bind(assignedInstructor).first();
     if(!validInstructor)return json({error:"選択した担当教官が登録されていません"},400);
   }
   const key=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();
   const tid=Number(orientation.training_id);

   // Orientation is wholly admin-managed, so clear any old application/state first.
   await env.DB.prepare("DELETE FROM reservations WHERE training_id=? AND lower(trim(COALESCE(discord_id,'')))=lower(trim(?))")
     .bind(tid,key).run();

   if(completed){
     const jst=new Date(Date.now()+9*60*60*1000);
     const completedDate=[
       jst.getUTCFullYear(),
       String(jst.getUTCMonth()+1).padStart(2,"0"),
       String(jst.getUTCDate()).padStart(2,"0")
     ].join("-");

     await env.DB.prepare(`
       INSERT INTO reservations(
         training_id,player_name,discord_id,affiliation,note,status,
         preferred_date,preferred_time,preferred_date2,preferred_time2,preferred_date3,preferred_time3,
         assigned_instructor,confirmed_date,confirmed_time,confirmed_preference,completed_at
       )
       VALUES(?,?,?,?,?,'completed','','','','','','',?,'','',0,?)
     `).bind(
       tid,
       String(profile.player_name||"研修生"),
       key,
       "",
       "管理者によるオリエンテーション修了登録",
       assignedInstructor,
       completedDate
     ).run();
   }

   await refreshTraineeFullCompletion(env,Number(orientationMatch[1]));
   return json({ok:true,completed,assigned_instructor:completed?assignedInstructor:""});
 }

 let traineeDeleteMatch=path.match(/^\/api\/admin\/trainees\/(\d+)$/);
 if(traineeDeleteMatch && method==="DELETE"){
   await ensureTraineeProfiles(env);
   const p=await env.DB.prepare("SELECT id,player_name,login_name,discord_id FROM trainee_profiles WHERE id=?").bind(Number(traineeDeleteMatch[1])).first();
   if(!p)return json({error:"研修生が見つかりません"},404);
   const key=String(p.discord_id||p.login_name||p.player_name||"").trim();
   await env.DB.prepare("DELETE FROM reservations WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?))").bind(key).run();
   await env.DB.prepare("DELETE FROM trainee_profiles WHERE id=?").bind(Number(traineeDeleteMatch[1])).run();
   return json({ok:true});
 }

 if(path==="/api/admin/surveys/delete-all" && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   await ensureTrainingSurveys(env);

   const count=await env.DB.prepare("SELECT COUNT(*) c FROM training_surveys").first();
   await env.DB.prepare("DELETE FROM training_surveys").run();

   return json({ok:true,deleted:Number(count?.c||0)});
 }

 let surveyDeleteMatch=path.match(/^\/api\/admin\/surveys\/(\d+)$/);
 if(surveyDeleteMatch && method==="DELETE"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   await ensureTrainingSurveys(env);

   const id=Number(surveyDeleteMatch[1]||0);
   if(!id)return json({error:"対象アンケートが不正です"},400);

   const before=await env.DB.prepare(`
     SELECT id,training_title,player_name,assigned_instructor
     FROM training_surveys
     WHERE id=?
     LIMIT 1
   `).bind(id).first();

   if(!before)return json({error:"アンケート結果が見つかりません"},404);

   await env.DB.prepare("DELETE FROM training_surveys WHERE id=?").bind(id).run();

   return json({
     ok:true,
     deleted_id:id,
     training_title:String(before.training_title||""),
     player_name:String(before.player_name||""),
     assigned_instructor:String(before.assigned_instructor||"")
   });
 }


 if(path==="/api/admin/surveys/questions" && method==="POST"){
   await ensureTrainingSurveys(env);
   const b=await request.json().catch(()=>({}));const label=String(b.label||'').trim().slice(0,150);
   if(b.id){await env.DB.prepare("UPDATE survey_questions SET active=0 WHERE id=?").bind(Number(b.id)).run();}
   if(label)await env.DB.prepare("INSERT INTO survey_questions(label) VALUES(?)").bind(label).run();
   return json({ok:true});
 }
 if(path==="/api/admin/surveys/analysis" && method==="GET"){
   await ensureTrainingSurveys(env);
   const rows=await env.DB.prepare("SELECT * FROM training_surveys ORDER BY id DESC").all();
   const pending=await env.DB.prepare(`SELECT r.id,r.player_name,t.title training_title,r.assigned_instructor,r.completed_at FROM reservations r LEFT JOIN trainings t ON t.id=r.training_id LEFT JOIN training_surveys s ON s.reservation_id=r.id WHERE r.status='completed' AND s.id IS NULL AND COALESCE(r.note,'')<>'途中参加による既修了認定' AND COALESCE(t.title,'')<>'オリエンテーション' ORDER BY r.id DESC`).all();
   const questions=await env.DB.prepare("SELECT * FROM survey_questions WHERE active=1 ORDER BY id").all();
   return json({rows:rows.results||[],pending:pending.results||[],questions:questions.results||[]});
 }
 if(path==="/api/admin/surveys" && method==="GET"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   await ensureTrainingSurveys(env);
   const rows=await env.DB.prepare(`
     SELECT id,player_name,training_title,assigned_instructor,
            instructor_rating,content_rating,difficulty_rating,satisfaction_rating,comment,created_at
     FROM training_surveys ORDER BY id DESC LIMIT 200
   `).all();
   const summary=await env.DB.prepare(`
     SELECT assigned_instructor,COUNT(*) responses,
            ROUND(AVG(instructor_rating),2) avg_instructor_rating,
            ROUND(AVG(content_rating),2) avg_content_rating,
            ROUND(AVG(satisfaction_rating),2) avg_satisfaction_rating
     FROM training_surveys
     WHERE trim(COALESCE(assigned_instructor,''))<>''
     GROUP BY assigned_instructor
     ORDER BY avg_instructor_rating DESC,responses DESC
   `).all();
   return json({ok:true,rows:rows?.results||[],summary:summary?.results||[]});
 }


 if(path==="/api/admin/trainee-progress/complete-one" && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   try{
     await ensureTraineeProfiles(env);
     await ensureTrainingPrograms(env);
     await ensureReservationInstructor(env);
     await ensureReservationPreferredSchedule(env);
     await ensureReservationNotifications(env);
     await ensureInstructors(env);

     const b=await request.json().catch(()=>({}));
     const key=String(b.discord_id||"").trim();
     const trainingId=Number(b.training_id||0);
     const reservationId=Number(b.reservation_id||0);
     const assignedInstructor=String(b.assigned_instructor||"").trim();
     const completedDate=String(b.completed_date||"").trim();

     if(!key)return json({error:"研修生の識別情報が必要です"},400);
     if(!trainingId)return json({error:"対象研修が不正です"},400);
     if(!assignedInstructor)return json({error:"担当教官を選択してください"},400);
     if(!/^\d{4}-\d{2}-\d{2}$/.test(completedDate))return json({error:"受講日を選択してください"},400);

     const instructor=await env.DB.prepare(
       "SELECT id,name FROM instructors WHERE discord_user_id IS NOT NULL AND lower(trim(name))=lower(trim(?)) LIMIT 1"
     ).bind(assignedInstructor).first();
     if(!instructor)return json({error:"登録されていない教官です"},400);

     const profile=await env.DB.prepare(`
       SELECT id,player_name,discord_id,login_name,affiliation
       FROM trainee_profiles
       WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
          OR lower(trim(COALESCE(login_name,'')))=lower(trim(?))
          OR lower(trim(COALESCE(player_name,'')))=lower(trim(?))
       LIMIT 1
     `).bind(key,key,key).first();
     if(!profile)return json({error:"研修生が見つかりません"},404);

     const training=await env.DB.prepare(`
       SELECT t.id,t.title
       FROM trainings t
       JOIN training_programs p ON p.training_id=t.id
       WHERE t.id=? AND COALESCE(p.active,1)=1
       LIMIT 1
     `).bind(trainingId).first();
     if(!training)return json({error:"対象研修が見つかりません"},404);

     const canonical=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();

     const already=await env.DB.prepare(`
       SELECT id FROM reservations
       WHERE training_id=? AND status='completed'
         AND (
           lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
           OR lower(trim(COALESCE(player_name,'')))=lower(trim(?))
         )
       ORDER BY id DESC LIMIT 1
     `).bind(trainingId,canonical,String(profile.player_name||key)).first();
     if(already)return json({error:"この研修はすでに受講済みです"},409);

     let target=null;
     if(reservationId){
       target=await env.DB.prepare(`
         SELECT id,status,training_id,discord_id,player_name
         FROM reservations
         WHERE id=? AND training_id=?
           AND (
             lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
             OR lower(trim(COALESCE(player_name,'')))=lower(trim(?))
           )
         LIMIT 1
       `).bind(reservationId,trainingId,canonical,String(profile.player_name||key)).first();
     }

     if(target){
       await env.DB.prepare(`
         UPDATE reservations
         SET status='completed',
             assigned_instructor=?,
             completed_at=?,
             confirmed_date=CASE WHEN trim(COALESCE(confirmed_date,''))='' THEN ? ELSE confirmed_date END,
             pending_announce_sent_at=''
         WHERE id=?
       `).bind(assignedInstructor,completedDate,completedDate,Number(target.id)).run();
     }else{
       await env.DB.prepare(`
         INSERT INTO reservations(
           training_id,player_name,discord_id,affiliation,note,status,
           preferred_date,preferred_time,preferred_date2,preferred_time2,preferred_date3,preferred_time3,
           assigned_instructor,confirmed_date,confirmed_time,confirmed_preference,completed_at,
           exam_result,exam_score
         )
         VALUES(?,?,?,?,?,'completed','','','','','','',?,?,'',0,?,'',NULL)
       `).bind(
         trainingId,
         String(profile.player_name||"研修生"),
         canonical,
         String(profile.affiliation||""),
         "管理者による個別受講済み登録",
         assignedInstructor,
         completedDate,
         completedDate
       ).run();
     }

     await refreshTraineeFullCompletion(env,Number(profile.id));

     return json({
       ok:true,
       training_id:trainingId,
       training_title:String(training.title||"研修"),
       assigned_instructor:assignedInstructor,
       completed_date:completedDate,
       dm_sent:false
     });
   }catch(err){
     console.error("complete one training error",err);
     return json({error:"個別の受講済み登録中にエラーが発生しました"},500);
   }
 }

 if(path==="/api/admin/trainee-progress" && method==="GET"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   try{
     await ensureTraineeProfiles(env);
     await ensureTrainingPrograms(env);
     await ensureReservationNotifications(env);

     const key=(url.searchParams.get("discord_id")||"").trim();
     if(!key)return json({error:"研修生の識別情報が必要です"},400);

     let profile=await env.DB.prepare(`
       SELECT id,player_name,discord_id,login_name,affiliation,rank,
              COALESCE(all_completed_at,'') AS all_completed_at
       FROM trainee_profiles
       WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
          OR lower(trim(COALESCE(login_name,'')))=lower(trim(?))
          OR lower(trim(COALESCE(player_name,'')))=lower(trim(?))
       LIMIT 1
     `).bind(key,key,key).first();

     if(!profile)return json({error:"研修生が見つかりません"},404);

     const canonical=String(profile.discord_id||profile.login_name||profile.player_name||"").trim();
     const q=await env.DB.prepare(`
       SELECT
         p.id AS program_id,
         p.training_id,
         COALESCE(r.id,0) AS reservation_id,
         COALESCE(t.title,p.name) AS title,
         COALESCE(r.status,'') AS status,
         COALESCE(r.completed_at,'') AS completed_at,
         COALESCE(r.confirmed_date,'') AS confirmed_date,
         COALESCE(r.confirmed_time,'') AS confirmed_time,
         COALESCE(r.assigned_instructor,'') AS assigned_instructor,
         COALESCE(r.note,'') AS note,
         COALESCE(r.exam_result,'') AS exam_result,
         r.exam_score
       FROM training_programs p
       JOIN trainings t ON t.id=p.training_id
       LEFT JOIN reservations r
         ON r.id=(
           SELECT r2.id
           FROM reservations r2
           WHERE r2.training_id=p.training_id
             AND (
               lower(trim(COALESCE(r2.discord_id,'')))=lower(trim(?))
               OR lower(trim(COALESCE(r2.player_name,'')))=lower(trim(?))
             )
           ORDER BY
             CASE r2.status
               WHEN 'completed' THEN 0
               WHEN 'reserved' THEN 1
               WHEN 'pending' THEN 2
               WHEN 'retake' THEN 3
               WHEN 'absent' THEN 4
               WHEN 'cancelled' THEN 5
               ELSE 6
             END,
             r2.id DESC
           LIMIT 1
         )
       WHERE COALESCE(p.active,1)=1
       ORDER BY COALESCE(p.sort_order,0),p.id
     `).bind(canonical,String(profile.player_name||key)).all();

     const programs=Array.isArray(q?.results)?q.results:[];
     const completed=programs.filter(x=>String(x.status)==="completed").length;
     const refreshed=await refreshTraineeFullCompletion(env,Number(profile.id));
     profile.all_completed_at=refreshed.completed?String(refreshed.date||profile.all_completed_at||""):"";

     return json({
       profile,
       programs,
       completed,
       total:programs.length,
       all_completed:refreshed.completed,
       all_completed_at:profile.all_completed_at
     });
   }catch(err){
     console.error("admin trainee progress error",err);
     return json({error:"研修進捗表の取得中にエラーが発生しました"},500);
   }
 }

 if(path==="/api/admin/trainee-history" && method==="GET"){
   try{
     await ensureTraineeProfiles(env);
     await ensureReservationNotifications(env);
     const key=(url.searchParams.get("discord_id")||"").trim();
     if(!key)return json({error:"研修生の識別情報が必要です"},400);

     let profile=await env.DB.prepare(`
       SELECT id,player_name,discord_id,login_name,affiliation,rank,
              COALESCE(admin_memo,'') AS admin_memo,
              COALESCE(all_completed_at,'') AS all_completed_at
       FROM trainee_profiles
       WHERE lower(trim(COALESCE(discord_id,'')))=lower(trim(?))
          OR lower(trim(COALESCE(login_name,'')))=lower(trim(?))
          OR lower(trim(COALESCE(player_name,'')))=lower(trim(?))
       LIMIT 1
     `).bind(key,key,key).first();

     const canonical=String(profile?.discord_id||profile?.login_name||key).trim();
     const playerName=String(profile?.player_name||key).trim();

     const q=await env.DB.prepare(`
       SELECT
         r.id,r.training_id,r.player_name,r.discord_id,r.affiliation,r.note,r.status,
         r.assigned_instructor,r.confirmed_date,r.confirmed_time,
         r.preferred_date,r.preferred_time,
         COALESCE(r.completed_at,'') AS completed_at,
         COALESCE(t.title,'研修') AS title
       FROM reservations r
       LEFT JOIN trainings t ON t.id=r.training_id
       WHERE lower(trim(COALESCE(r.discord_id,'')))=lower(trim(?))
          OR lower(trim(COALESCE(r.player_name,'')))=lower(trim(?))
       ORDER BY r.id DESC
     `).bind(canonical,playerName).all();

     const history=Array.isArray(q?.results)?q.results:[];
     if(!profile && !history.length)return json({error:"研修生が見つかりません"},404);

     if(!profile){
       const latest=history[0]||{};
       profile={
         player_name:latest.player_name||"研修生",
         discord_id:latest.discord_id||"",
         affiliation:latest.affiliation||"",
         rank:"",
         admin_memo:"",
         all_completed_at:""
       };
     }

     const stats={pending:0,reserved:0,completed:0,retake:0,absent:0,cancelled:0};
     for(const x of history)if(stats[x.status]!==undefined)stats[x.status]++;

     const safeHistory=history.map(x=>({
       ...x,
       training_date:String(x.completed_at||x.confirmed_date||x.preferred_date||""),
       start_time:String(x.confirmed_time||x.preferred_time||""),
       end_time:""
     }));

     return json({profile,stats,history:safeHistory});
   }catch(err){
     console.error("trainee-history error",err);
     return json({error:"研修履歴の取得中にエラーが発生しました"},500);
   }
 }

 if(path==="/api/availability-options" && method==="GET"){
   const targetDate=String(url.searchParams.get("date")||"").trim();
   if(!/^\d{4}-\d{2}-\d{2}$/.test(targetDate))return json({error:"日付が不正です"},400);

   const registeredOptions=await getPublicAvailabilityOptions(env,targetDate);
   const options=[];
   for(let m=0;m<24*60;m+=15)options.push(minutesToHhmm(m));

   await ensureInstructorAvailability(env);
   await ensureInstructorDayStatus(env);

   const offQ=await env.DB.prepare(
     "SELECT instructor_name FROM instructor_day_status WHERE target_date=? AND status='off'"
   ).bind(targetDate).all();
   const offNames=new Set(
     (offQ.results||[])
       .map(x=>String(x.instructor_name||"").trim().toLowerCase())
       .filter(Boolean)
   );

   const rangeQ=await env.DB.prepare(`
     SELECT instructor_name,start_time,end_time
     FROM instructor_availability
     WHERE available_date=?
     ORDER BY start_time,instructor_name COLLATE NOCASE
   `).bind(targetDate).all();

   const ranges=(rangeQ.results||[])
     .filter(x=>!offNames.has(String(x.instructor_name||"").trim().toLowerCase()))
     .map(x=>({
       instructor:String(x.instructor_name||"").trim(),
       start:String(x.start_time||"").trim(),
       end:String(x.end_time||"").trim()
     }))
     .filter(x=>x.start&&x.end);

   return json({
     ok:true,
     date:targetDate,
     options,
     registered_options:registeredOptions,
     count:options.length,
     ranges
   });
 }

 if(path==="/api/training-policy" && method==="GET"){
   return json(await getTrainingPolicy(env));
 }
 if(path==="/api/admin/training-policy" && method==="GET"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   return json(await getTrainingPolicy(env));
 }
 if(path==="/api/admin/training-policy" && method==="PUT"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   const b=await request.json().catch(()=>({}));
   const body=String(b.body||"").trim();
   if(body.length<20)return json({error:"研修ポリシー本文が短すぎます"},400);
   if(body.length>10000)return json({error:"研修ポリシー本文が長すぎます"},400);
   await ensureTrainingPolicy(env);
   await env.DB.prepare("UPDATE training_policy SET body=?,updated_at=CURRENT_TIMESTAMP WHERE id=1").bind(body).run();
   return json({ok:true});
 }

 if(path==="/api/admin/training-cycle-reset/run" && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   return json({ok:true,...await resetExpiredTrainingCycles(env)});
 }

 if(path==="/api/admin/expired-pending/run" && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   return json(await runExpiredPendingReservations(env));
 }

 if(path==="/api/admin/orientation-announcement/run" && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   const result=await runOrientationPendingAnnouncement(env);
   return json({ok:true,...result});
 }

 if(path==="/api/admin/pending-approval-announcement/run" && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   const result=await runPendingApprovalAnnouncement(env);
   return json({ok:true,mode:"once_per_clock_hour",...result});
 }

 if(path==="/api/admin/discord-reminder-today/run" && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   const result=await runSameDayReminder(env);
   return json({ok:true,...result});
 }

 if(path==="/api/admin/discord-reminder/run" && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   const result=await runTrainingReminder(env);
   return json({ok:true,...result});
 }

 if(path==="/api/admin/discord-bot/status" && method==="GET"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   return json({configured:!!String(env.DISCORD_BOT_TOKEN||"").trim()});
 }

 if(path==="/api/admin/discord-training-webhook/status" && method==="GET"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   const webhookConfigured=!!String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
   const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
   return json({
     configured:webhookConfigured,
     role_configured:/^\d{15,25}$/.test(roleId)
   });
 }

 if(path==="/api/admin/discord-training-webhook/test" && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   if(!String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim())return json({error:"DISCORD_TRAINING_WEBHOOK_URL が未設定です"},400);
   const result=await sendTrainingApplicationDiscordNotification(env,{
     training_title:"通知テスト",
     player_name:"システム管理者",
     preferred_date:"TEST",
     preferred_time:"",
     note:"Discord研修申請通知の接続テストです。"
   });
   if(!result.ok)return json({error:"Discord通知に失敗しました",status:result.status||0},502);
   return json({ok:true});
 }

 let startReservationMatch=path.match(/^\/api\/admin\/reservations\/(\d+)\/start$/);
 if(startReservationMatch && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   await ensureReservationNotifications(env);
   const reservationId=Number(startReservationMatch[1]);
   const row=await env.DB.prepare(`
     SELECT id,status,confirmed_date,confirmed_time,COALESCE(training_started_at,'') AS training_started_at
     FROM reservations WHERE id=?
   `).bind(reservationId).first();
   if(!row)return json({error:"予約が見つかりません"},404);
   if(String(row.status||"")!=="reserved")return json({error:"予約確定中の研修だけ開始できます",detail:"現在の状態: "+String(row.status||"未設定")},409);
   if(!String(row.confirmed_date||"").trim()||!String(row.confirmed_time||"").trim())return json({error:"確定日時が設定されていません"},409);
   if(String(row.training_started_at||"").trim())return json({ok:true,already_started:true,training_started_at:row.training_started_at});
   const startedAt=new Date().toISOString();
   const updated=await env.DB.prepare(
     "UPDATE reservations SET training_started_at=? WHERE id=? AND status='reserved' AND trim(COALESCE(training_started_at,''))=''"
   ).bind(startedAt,reservationId).run();
   if(Number(updated?.meta?.changes||0)<1)return json({error:"研修開始を保存できませんでした",detail:"D1更新件数が0件でした"},409);
   return json({ok:true,training_started_at:startedAt});
 }

 let acceptReservationMatch=path.match(/^\/api\/admin\/reservations\/(\d+)\/accept$/);
 if(acceptReservationMatch && method==="POST"){
   const reservationId=Number(acceptReservationMatch[1]);
   const b=await request.json().catch(()=>({}));
   const instructor=String(b.instructor||"").trim();
   if(!instructor)return json({error:"教官名が必要です"},400);

   await ensureTrainingRankRequirements(env);
   const row=await env.DB.prepare(`
     SELECT r.id,r.status,r.preferred_date,r.preferred_time,r.training_id,
            r.player_name,COALESCE(t.title,'研修') AS title,
            COALESCE(t.min_instructor_rank,'教官') AS min_instructor_rank
     FROM reservations r
     LEFT JOIN trainings t ON t.id=r.training_id
     WHERE r.id=?
   `).bind(reservationId).first();

   if(!row)return json({error:"申請が見つかりません"},404);
   if(row.status!=="pending")return json({error:"この申請はすでに処理されています"},409);

   const candidates=await getAvailableInstructorsForDateTime(env,row.preferred_date,row.preferred_time,row.min_instructor_rank||"教官");
   if(!candidates.some(x=>x.toLowerCase()===instructor.toLowerCase())){
     return json({error:"この教官は現在この時間の対応可能教官ではありません"},409);
   }

   await env.DB.prepare(`
     UPDATE reservations
     SET status='reserved',
         assigned_instructor=?,
         confirmed_date=preferred_date,
         confirmed_time=preferred_time,
         confirmed_preference=1,
         training_started_at=''
     WHERE id=? AND status='pending'
   `).bind(instructor,reservationId).run();

   return json({ok:true,instructor});
 }

 if(path==="/api/admin/reservation-control" && method==="GET"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   await ensureWrittenExam326(env);
   // 画面を開いた時点で期限超過を即時反映
   await runExpiredPendingReservations(env);
   await ensureReservationInstructor(env);
   await ensureReservationPreferredSchedule(env);
   await ensureReservationNotifications(env);
   const {results}=await env.DB.prepare(`
     SELECT
       r.id,
       r.training_id,
       r.player_name,
       r.discord_id,
       r.affiliation,
       r.note,
       r.status,
       r.assigned_instructor,
       r.preferred_date,
       r.preferred_time,
       r.preferred_date2,
       r.preferred_time2,
       r.preferred_date3,
       r.preferred_time3,
       r.confirmed_date,
       r.confirmed_time,
       r.confirmed_preference,
       COALESCE(r.exam_result,'') AS exam_result,
       r.exam_score,
       w.status AS written_status,w.score AS written_score,w.pass_score AS written_pass_score,
       COALESCE(r.training_started_at,'') AS training_started_at,
       CASE WHEN trim(COALESCE(r.training_started_at,''))<>'' THEN 1 ELSE 0 END AS training_started,
       r.created_at,
       t.title,
       t.training_date,
       t.start_time,
       t.instructor,
       COALESCE(t.min_instructor_rank,'教官') AS min_instructor_rank
     FROM reservations r
     JOIN trainings t ON t.id=r.training_id
     LEFT JOIN written_exam_attempts326 w ON w.reservation_id=r.id
     WHERE r.status IN ('pending','reserved','completed','retake','absent','expired')
     ORDER BY
       CASE r.status WHEN 'pending' THEN 0 WHEN 'reserved' THEN 1 WHEN 'retake' THEN 2 WHEN 'completed' THEN 3 WHEN 'absent' THEN 4 ELSE 5 END,
       CASE WHEN t.training_date IS NULL OR t.training_date='' THEN 1 ELSE 0 END,
       t.training_date ASC,
       t.start_time ASC,
       r.id DESC
   `).all();
   return json(results||[]);
 }



 
 let traineeRecordMatch=path.match(/^\/api\/admin\/trainee-records\/(\d+)$/);
 if(traineeRecordMatch && method==="GET"){
   await ensureTraineeProfiles(env);await ensureReservationNotifications(env);
   const id=Number(traineeRecordMatch[1]);
   const profile=await env.DB.prepare("SELECT id,player_name,discord_id,login_name,COALESCE(admin_memo,'') AS admin_memo,COALESCE(handoff_memo,'') AS handoff_memo,COALESCE(all_completed_at,'') AS all_completed_at FROM trainee_profiles WHERE id=?").bind(id).first();
   if(!profile)return json({error:"研修生が見つかりません"},404);
   const keys=[profile.discord_id,profile.login_name,profile.player_name].map(x=>String(x||"").trim().toLowerCase()).filter(Boolean);
   const q=await env.DB.prepare("SELECT r.id,r.training_id,r.player_name,r.discord_id,r.status,r.note,r.assigned_instructor,r.confirmed_date,r.confirmed_time,r.completed_at,r.exam_result,r.exam_score,COALESCE(t.title,'研修') AS title FROM reservations r LEFT JOIN trainings t ON t.id=r.training_id ORDER BY r.id DESC").all();
   const rows=(q.results||[]).filter(r=>[r.discord_id,r.player_name].map(x=>String(x||"").trim().toLowerCase()).filter(Boolean).some(k=>keys.includes(k)));
   const labels={completed:"受講済み",retake:"再受講",absent:"欠席",reserved:"予約確定",pending:"承認待ち",expired:"期限超過",cancelled:"取消"};
   const history=rows.map(r=>{
     const isPatrolPracticalExam=isPatrolPracticalExamTitle(r.title);
     const status_label=(isPatrolPracticalExam && r.status==='completed')?'合格':(labels[r.status]||r.status);
     return {...r,status_label};
   });
   const passValues=new Set(["pass","passed","合格","ok","success"]);
   const stats={completed:history.filter(x=>x.status==="completed").length,retake:history.filter(x=>x.status==="retake").length,absent:history.filter(x=>x.status==="absent").length,pass:history.filter(x=>passValues.has(String(x.exam_result||"").trim().toLowerCase())).length};

   const cycle_info=await getTraineeCycleInfo(env,profile);

   await ensureTrainingPrograms(env);
   const programsQ=await env.DB.prepare(`
     SELECT p.training_id,COALESCE(t.title,p.name,'研修') AS title,COALESCE(p.sort_order,p.id) AS sort_order
     FROM training_programs p
     LEFT JOIN trainings t ON t.id=p.training_id
     WHERE COALESCE(p.active,1)=1 AND p.training_id IS NOT NULL
     ORDER BY COALESCE(p.sort_order,p.id),p.id
   `).all();

   const requirements=(programsQ.results||[]).map(program=>{
     const trainingId=Number(program.training_id||0);
     const rows=history.filter(x=>Number(x.training_id||0)===trainingId);
     const hasCompleted=rows.some(x=>x.status==="completed");
     const latest=rows[0]||null;
     let state="uncompleted";
     if(hasCompleted)state="completed";
     else if(latest?.status==="retake")state="retake";
     else if(["reserved","pending"].includes(String(latest?.status||"")))state="scheduled";
     return {training_id:trainingId,title:String(program.title||"研修"),state};
   });

   await ensureHandoff3171(env);
   const handoff_history=(await env.DB.prepare("SELECT actor,at,memo FROM handoff_history3171 WHERE profile_id=? ORDER BY id DESC LIMIT 30").bind(id).all()).results||[];
   await ensureHandoff320(env);
   const actor=await getAdminAccount();
   const handoffs=(await env.DB.prepare("SELECT h.*, EXISTS(SELECT 1 FROM handoff_reads320 r WHERE r.handoff_id=h.id AND r.actor_id=?) AS seen,(SELECT group_concat(r.actor || ' / ' || r.at, ' | ') FROM handoff_reads320 r WHERE r.handoff_id=h.id) AS readers FROM handoff320 h WHERE profile_id=? ORDER BY (important=1 AND resolved_at IS NULL) DESC,id DESC LIMIT 100").bind(actor.id,id).all()).results||[];
   return json({ok:true,profile,history,stats,cycle_info,requirements,handoff_history,handoffs});
 }
 const h320=path.match(/^\/api\/admin\/trainee-records\/(\d+)\/handoff320(?:\/(\d+)\/(read|resolve))?$/);
 if(h320 && method==='POST'){
   const actor=await getAdminAccount();if(!actor)return json({error:'ログインが必要です'},401);
   await ensureHandoff320(env);await ensureTraineeProfiles(env);
   const pid=Number(h320[1]),name=String(actor.display_name||actor.username||'教官'),at=new Date().toISOString();
   if(!await env.DB.prepare('SELECT id FROM trainee_profiles WHERE id=?').bind(pid).first())return json({error:'研修生が見つかりません'},404);
   if(h320[2]){
     const hid=Number(h320[2]);if(!await env.DB.prepare('SELECT id FROM handoff320 WHERE id=? AND profile_id=?').bind(hid,pid).first())return json({error:'記録が見つかりません'},404);
     if(h320[3]==='read')await env.DB.prepare('INSERT OR IGNORE INTO handoff_reads320 VALUES(?,?,?,?)').bind(hid,actor.id,name,at).run();
     else await env.DB.prepare('UPDATE handoff320 SET resolved_at=?,resolved_by=? WHERE id=? AND resolved_at IS NULL').bind(at,name,hid).run();
   }else{
     const b=await request.json().catch(()=>({})),[level,memo,important]=handoffValues(b);if(!memo&&!level)return json({error:'内容を入力してください'},400);
     await env.DB.prepare('INSERT INTO handoff320(profile_id,actor,at,level,memo,important) VALUES(?,?,?,?,?,?)').bind(pid,name,at,level,memo,important).run();
   }return json({ok:true});
 }
 let traineeHandoffMatch=path.match(/^\/api\/admin\/trainee-records\/(\d+)\/handoff$/);
 if(traineeHandoffMatch && method==="PATCH"){
   await ensureTraineeProfiles(env);
   const b=await request.json().catch(()=>({}));const memo=String(b.memo||"").trim().slice(0,5000);
   const id=Number(traineeHandoffMatch[1]),actor=await getAdminAccount();
   if(!actor)return json({error:"ログインが必要です"},401);
   const old=await env.DB.prepare('SELECT handoff_memo FROM trainee_profiles WHERE id=?').bind(id).first();
   if(!old)return json({error:"研修生が見つかりません"},404);
   await ensureHandoff3171(env);
   if(String(old.handoff_memo||'')!==memo)await env.DB.batch([
     env.DB.prepare('UPDATE trainee_profiles SET handoff_memo=? WHERE id=?').bind(memo,id),
     env.DB.prepare('INSERT INTO handoff_history3171(profile_id,actor,at,memo) VALUES(?,?,?,?)').bind(id,String(actor.display_name||actor.name||actor.username||'教官')+' (#'+actor.id+')',new Date().toISOString(),memo)
   ]);
   return json({ok:true,memo});
 }
 if(path==="/api/admin/instructor-calendar" && method==="GET"){
   await ensureInstructors(env);await ensureInstructorAvailability(env);await ensureInstructorDayStatus(env);await ensureReservationInstructor(env);
   const month=String(url.searchParams.get("month")||"").trim();if(!/^\d{4}-\d{2}$/.test(month))return json({error:"monthはYYYY-MM形式で指定してください"},400);
   const start=month+"-01";const parts=month.split("-").map(Number),yy=parts[0],mm=parts[1];const nextMonth=(mm===12?(yy+1)+"-01":yy+"-"+String(mm+1).padStart(2,"0"))+"-01";
   const instructorsQ=await env.DB.prepare("SELECT name,COALESCE(instructor_rank,'教官') AS instructor_rank FROM instructors ORDER BY name COLLATE NOCASE").all();
   const availabilityQ=await env.DB.prepare("SELECT instructor_name,available_date,start_time,end_time FROM instructor_availability WHERE available_date>=? AND available_date<? ORDER BY available_date,start_time,instructor_name COLLATE NOCASE").bind(start,nextMonth).all();
   const offQ=await env.DB.prepare("SELECT instructor_name,target_date,status,note FROM instructor_day_status WHERE target_date>=? AND target_date<? AND status='off' ORDER BY target_date,instructor_name COLLATE NOCASE").bind(start,nextMonth).all();
   const reservationQ=await env.DB.prepare("SELECT COALESCE(r.assigned_instructor,'') AS instructor_name,COALESCE(r.confirmed_date,'') AS confirmed_date,COALESCE(r.confirmed_time,'') AS confirmed_time,COALESCE(t.title,'研修') AS title FROM reservations r LEFT JOIN trainings t ON t.id=r.training_id WHERE r.status='reserved' AND COALESCE(r.assigned_instructor,'')<>'' AND r.confirmed_date>=? AND r.confirmed_date<? ORDER BY r.confirmed_date,r.confirmed_time,r.assigned_instructor").bind(start,nextMonth).all();
   const items=[];for(const x of (availabilityQ.results||[]))items.push({type:"availability",date:String(x.available_date||""),instructor_name:String(x.instructor_name||""),time:String(x.start_time||"")+"〜"+String(x.end_time||"")});for(const x of (offQ.results||[]))items.push({type:"off",date:String(x.target_date||""),instructor_name:String(x.instructor_name||""),time:"",note:String(x.note||"")});for(const x of (reservationQ.results||[]))items.push({type:"reservation",date:String(x.confirmed_date||""),instructor_name:String(x.instructor_name||""),time:String(x.confirmed_time||""),title:String(x.title||"研修")});
   return json({ok:true,month,instructors:instructorsQ.results||[],items});
 }

if(path==="/api/admin/instructor-ranking" && method==="GET"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);

   await ensureTrainingSurveys(env);
   await ensureTrainingCycleResetTables(env);
   await ensureReservationNotifications(env);
   await ensureInstructors(env);

   const instructorsQ=await env.DB.prepare(`
     SELECT name,COALESCE(NULLIF(TRIM(instructor_rank),''),'教官') AS instructor_rank
     FROM instructors
     ORDER BY name COLLATE NOCASE
   `).all();

   const currentQ=await env.DB.prepare(`
     SELECT
       r.id AS reservation_id,
       COALESCE(r.assigned_instructor,'') AS assigned_instructor,
       COALESCE(r.status,'') AS status,
       COALESCE(r.note,'') AS note,
       COALESCE(r.confirmed_date,'') AS confirmed_date,
       COALESCE(r.completed_at,'') AS completed_at,
       COALESCE(r.exam_result,'') AS exam_result,
       COALESCE(t.title,'') AS training_title
     FROM reservations r
     LEFT JOIN trainings t ON t.id=r.training_id
     WHERE r.status IN ('completed','retake')
   `).all();

   const archivedQ=await env.DB.prepare(`
     SELECT
       reservation_id,
       COALESCE(assigned_instructor,'') AS assigned_instructor,
       COALESCE(status,'') AS status,
       COALESCE(note,'') AS note,
       COALESCE(confirmed_date,'') AS confirmed_date,
       COALESCE(completed_at,'') AS completed_at,
       '' AS exam_result,
       COALESCE(training_title,'') AS training_title,
       COALESCE(archived_at,'') AS archived_at
     FROM training_cycle_reset_items
     WHERE status IN ('completed','retake')
   `).all();

   const surveyQ=await env.DB.prepare(`
     SELECT
       reservation_id,
       COALESCE(assigned_instructor,'') AS assigned_instructor,
       COALESCE(instructor_rating,0) AS instructor_rating
     FROM training_surveys
     WHERE trim(COALESCE(assigned_instructor,''))<>''
   `).all();

   const from=String(url.searchParams.get('from')||''),to=String(url.searchParams.get('to')||'');
   if([from,to].some(v=>v&&!/^\d{4}-\d{2}-\d{2}$/.test(v))||(from&&to&&from>to))return json({error:'期間が不正です'},400);
   const byReservation=new Map();
   const accept=(row,source)=>{
     const id=Number(row?.reservation_id||0);
     const instructor=String(row?.assigned_instructor||'').trim();
     const status=String(row?.status||'').trim();
     const note=String(row?.note||'').trim();
     if(!id || !instructor)return;
     if(instructor==='既修了認定' || note==='途中参加による既修了認定')return;
     const prev=byReservation.get(id);
     const priority={archive:1,current:2};
     if(!prev || priority[source]>priority[prev.source]){
       byReservation.set(id,{
         reservation_id:id,
         instructor,
         status,
         note,
         source,
         confirmed_date:String(row?.confirmed_date||'').slice(0,10),
         completed_at:String(row?.completed_at||'').slice(0,10),
         archived_at:String(row?.archived_at||'').slice(0,10),
         exam_result:String(row?.exam_result||'').trim().toLowerCase(),
         training_title:String(row?.training_title||'').trim()
       });
     }
   };

   for(const row of (archivedQ.results||[]))accept(row,'archive');
   for(const row of (currentQ.results||[]))accept(row,'current');

   if(from||to)for(const [id,row] of byReservation){const date=row.completed_at||row.confirmed_date;if(!date||(from&&date<from)||(to&&date>to))byReservation.delete(id);}
   const stats=new Map();
   const ensureStat=(name,rank='教官')=>{
     const key=String(name||'').trim().toLowerCase();
     if(!key)return null;
     if(!stats.has(key)){
       stats.set(key,{
         name:String(name||'').trim(),
         instructor_rank:normalizeInstructorRankServer(rank),
         count:0,
         completed_count:0,
         pass_count:0,
         retake_count:0,
         rating_total:0,
         rating_count:0,
         last_assigned_date:''
       });
     }
     return stats.get(key);
   };

   for(const row of (instructorsQ.results||[])){
     ensureStat(row.name,row.instructor_rank);
   }

   const passValues=new Set(['pass','passed','合格','ok','success']);
   for(const row of byReservation.values()){
     const s=ensureStat(row.instructor,'教官');
     if(!s)continue;
     s.count++;
     if(row.status==='completed')s.completed_count++;
     if(row.status==='retake')s.retake_count++;
     if(passValues.has(row.exam_result))s.pass_count++;
     const date=[row.completed_at,row.confirmed_date,row.archived_at]
       .map(x=>String(x||'').slice(0,10))
       .filter(Boolean)
       .sort()
       .pop()||'';
     if(date && (!s.last_assigned_date || date>s.last_assigned_date))s.last_assigned_date=date;
   }

   for(const row of (surveyQ.results||[])){
     if((from||to)&&!byReservation.has(Number(row.reservation_id)))continue;
     const instructor=String(row.assigned_instructor||'').trim();
     if(!instructor)continue;
     const s=ensureStat(instructor,'教官');
     if(!s)continue;
     const rating=Number(row.instructor_rating||0);
     if(rating>=1 && rating<=5){
       s.rating_total+=rating;
       s.rating_count++;
     }
   }

   const rows=[...stats.values()].map(s=>({
     name:s.name,
     instructor_rank:s.instructor_rank,
     count:s.count,
     completed_count:s.completed_count,
     pass_count:s.pass_count,
     retake_count:s.retake_count,
     average_rating:s.rating_count?Number((s.rating_total/s.rating_count).toFixed(2)):0,
     rating_count:s.rating_count,
     last_assigned_date:s.last_assigned_date
   })).sort((a,b)=>
     b.count-a.count ||
     b.average_rating-a.average_rating ||
     a.name.localeCompare(b.name,'ja')
   );

   return json({
     ok:true,
     rows,
     total_sessions:byReservation.size,
     registered_instructors:(instructorsQ.results||[]).length,
     sources:{
       current:(currentQ.results||[]).length,
       archived:(archivedQ.results||[]).length,
       survey:(surveyQ.results||[]).length
     }
   });
 }

 if(path==="/api/admin/instructor-day-status" && method==="GET"){
   await ensureInstructorDayStatus(env);
   const targetDate=String(url.searchParams.get("date")||"").trim();
   if(targetDate){
     if(!/^\d{4}-\d{2}-\d{2}$/.test(targetDate))return json({error:"日付が不正です"},400);
     const q=await env.DB.prepare(
       "SELECT instructor_name,target_date,status,note,updated_at FROM instructor_day_status WHERE target_date=? ORDER BY instructor_name COLLATE NOCASE"
     ).bind(targetDate).all();
     return json({ok:true,target_date:targetDate,rows:q.results||[]});
   }
   const q=await env.DB.prepare(
     "SELECT instructor_name,target_date,status,note,updated_at FROM instructor_day_status ORDER BY target_date DESC,instructor_name COLLATE NOCASE"
   ).all();
   return json({ok:true,rows:q.results||[]});
 }

 if(path==="/api/admin/instructor-day-status" && method==="POST"){
   await ensureInstructorDayStatus(env);
   const b=await request.json().catch(()=>({}));
   const instructor=String(b.instructor||"").trim();
   const note=String(b.note||"").trim().slice(0,200);
   const rawDates=Array.isArray(b.dates)?b.dates:[b.date];
   const dates=[...new Set(rawDates.map(x=>String(x||"").trim()).filter(Boolean))];
   if(!instructor)return json({error:"教官を選択してください"},400);
   if(!dates.length || dates.length>62)return json({error:"日付は1〜62日まで選択できます"},400);
   if(dates.some(x=>!/^\d{4}-\d{2}-\d{2}$/.test(x)))return json({error:"日付が不正です"},400);

   for(const targetDate of dates){
     await env.DB.prepare(`
       INSERT INTO instructor_day_status(instructor_name,target_date,status,note,updated_at)
       VALUES(?,?,'off',?,CURRENT_TIMESTAMP)
       ON CONFLICT(instructor_name,target_date) DO UPDATE SET
         status='off',note=excluded.note,updated_at=CURRENT_TIMESTAMP
     `).bind(instructor,targetDate,note).run();
   }

   return json({ok:true,instructor,dates,count:dates.length,status:"off",note});
 }

 if(path==="/api/admin/instructor-day-status/bulk-delete" && method==="POST"){
   await ensureInstructorDayStatus(env);
   const b=await request.json().catch(()=>({}));
   const instructor=String(b.instructor||"").trim();
   const dates=[...new Set((Array.isArray(b.dates)?b.dates:[]).map(x=>String(x||"").trim()).filter(Boolean))];
   if(!instructor)return json({error:"教官を選択してください"},400);
   if(!dates.length || dates.length>62)return json({error:"日付は1〜62日まで選択できます"},400);
   if(dates.some(x=>!/^\d{4}-\d{2}-\d{2}$/.test(x)))return json({error:"日付が不正です"},400);
   let count=0;
   for(const targetDate of dates){
     const result=await env.DB.prepare(
       "DELETE FROM instructor_day_status WHERE instructor_name=? AND target_date=?"
     ).bind(instructor,targetDate).run();
     count+=Number(result?.meta?.changes||0);
   }
   return json({ok:true,instructor,dates,count});
 }

 if(path==="/api/admin/instructor-day-status" && method==="DELETE"){
   await ensureInstructorDayStatus(env);
   const instructor=String(url.searchParams.get("instructor")||"").trim();
   const targetDate=String(url.searchParams.get("date")||"").trim();
   if(!instructor||!/^\d{4}-\d{2}-\d{2}$/.test(targetDate))return json({error:"教官または日付が不正です"},400);
   await env.DB.prepare(
     "DELETE FROM instructor_day_status WHERE instructor_name=? AND target_date=?"
   ).bind(instructor,targetDate).run();
   return json({ok:true});
 }

 if(path==="/api/admin/instructor-availability/missing" && method==="GET"){
   const targetDate=String(url.searchParams.get("date")||jstYmdOffset(1)).trim();
   if(!/^\d{4}-\d{2}-\d{2}$/.test(targetDate))return json({error:"日付が不正です"},400);
   const missing=await getMissingAvailabilityInstructors(env,targetDate);
   return json({ok:true,target_date:targetDate,missing,count:missing.length});
 }

 if(path==="/api/admin/instructor-availability/remind" && method==="POST"){
   const b=await request.json().catch(()=>({}));
   const targetDate=String(b.date||jstYmdOffset(1)).trim();
   if(!/^\d{4}-\d{2}-\d{2}$/.test(targetDate))return json({error:"日付が不正です"},400);
   const result=await sendMissingAvailabilityReminder(env,targetDate,{automatic:false});
   if(!result.ok)return json({error:"Discord催促通知に失敗しました",...result},502);
   return json({ok:true,...result});
 }

 if(path==="/api/admin/instructor-availability" && method==="GET"){
   await ensureInstructorAvailability(env);
   const today=jstTodayYmd();
   const {results}=await env.DB.prepare(`
     SELECT id,instructor_name,available_date,start_time,end_time,created_at
     FROM instructor_availability
     WHERE available_date>=?
     ORDER BY available_date,start_time,instructor_name COLLATE NOCASE
     LIMIT 500
   `).bind(today).all();
   return json(results||[]);
 }

 if(path==="/api/admin/instructor-availability/bulk" && method==="POST"){
   await ensureInstructorAvailability(env);
   await ensureInstructors(env);
   const b=await request.json().catch(()=>({}));

   const instructor=String(b.instructor||"").trim();
   const startDate=String(b.start_date||"").trim();
   const endDate=String(b.end_date||startDate).trim()||startDate;
   const weekdays=Array.isArray(b.weekdays)?b.weekdays.map(Number).filter(x=>x>=0&&x<=6):[];
   const mode=String(b.mode||"range")==="slots"?"slots":"range";

   if(!instructor)return json({error:"教官を選択してください"},400);
   const validInstructor=await env.DB.prepare("SELECT id FROM instructors WHERE discord_user_id IS NOT NULL AND lower(name)=lower(?) LIMIT 1").bind(instructor).first();
   if(!validInstructor)return json({error:"登録されていない教官です"},400);
   if(!/^\d{4}-\d{2}-\d{2}$/.test(startDate)||!/^\d{4}-\d{2}-\d{2}$/.test(endDate))return json({error:"日付が不正です"},400);
   if(startDate>endDate)return json({error:"終了日は開始日以降にしてください"},400);
   if(!weekdays.length)return json({error:"曜日を1つ以上選択してください"},400);

   let entries=[];
   if(mode==="slots"){
     const slots=Array.isArray(b.slots)?[...new Set(b.slots.map(x=>String(x||"").trim()))]:[];
     if(!slots.length)return json({error:"開始時刻を1つ以上選択してください"},400);
     if(slots.some(x=>!/^(?:[01]\d|2[0-3]):(?:00|30)$/.test(x)))return json({error:"開始時刻は30分単位で指定してください"},400);
     const slotEnd=(start)=>{
       const [hh,mm]=start.split(":").map(Number);
       const total=hh*60+mm+30;
       if(total>=1440)return "24:00";
       return String(Math.floor(total/60)).padStart(2,"0")+":"+String(total%60).padStart(2,"0");
     };
     entries=slots.map(start=>({start_time:start,end_time:slotEnd(start)}));
   }else{
     const startTime=String(b.start_time||"").trim();
     let endTime=String(b.end_time||"").trim();
     if(endTime==="24:00")endTime="23:59";
     if(!isValidQuarterHourTime(startTime) && !/^(?:[01]\d|2[0-3]):(?:00|15|30|45)$/.test(startTime))return json({error:"開始時間が不正です"},400);
     if(endTime!=="23:59" && !isValidQuarterHourTime(endTime))return json({error:"終了時間が不正です"},400);
     if(startTime>=endTime)return json({error:"終了時間は開始時間より後にしてください"},400);
     entries=[{start_time:startTime,end_time:endTime==="23:59"?"24:00":endTime}];
   }

   const start=new Date(startDate+"T00:00:00Z");
   const end=new Date(endDate+"T00:00:00Z");
   const maxDays=Math.floor((end-start)/86400000)+1;
   if(maxDays>62)return json({error:"一度に登録できる期間は最大62日です"},400);

   let inserted=0,skipped=0;
   for(let t=start.getTime();t<=end.getTime();t+=86400000){
     const d=new Date(t);
     if(!weekdays.includes(d.getUTCDay()))continue;
     const date=d.toISOString().slice(0,10);

     for(const e of entries){
       const r=await env.DB.prepare(`
         INSERT OR IGNORE INTO instructor_availability(
           instructor_name,available_date,start_time,end_time
         ) VALUES(?,?,?,?)
       `).bind(instructor,date,e.start_time,e.end_time).run();
       if(Number(r.meta?.changes||0)>0)inserted++; else skipped++;
     }
   }

   return json({ok:true,inserted,skipped,mode});
 }

 let availabilityDeleteMatch=path.match(/^\/api\/admin\/instructor-availability\/(\d+)$/);
 if(availabilityDeleteMatch && method==="DELETE"){
   await ensureInstructorAvailability(env);
   await env.DB.prepare("DELETE FROM instructor_availability WHERE id=?").bind(Number(availabilityDeleteMatch[1])).run();
   return json({ok:true});
 }

 if(path==='/api/admin/instructors/discord-link' && method==='POST'){
  if(!(await isOwnerAdmin()))return json({error:'forbidden'},403);
  await ensureInstructorDiscord(env);const b=await request.json().catch(()=>({}));const id=Number(b.id),discordId=String(b.discord_user_id||'').trim();
  if(!Number.isSafeInteger(id)||id<1||(discordId&&!/^\d{15,25}$/.test(discordId)))return json({error:'教官IDまたはDiscord IDが不正です'},400);
  const existing=await env.DB.prepare('SELECT id FROM instructors WHERE id=?').bind(id).first();if(!existing)return json({error:'教官が見つかりません'},404);
  const old=await env.DB.prepare('SELECT discord_user_id FROM instructors WHERE id=?').bind(id).first();
  if(!discordId){await ensureDiscordAdmins(env);if(old.discord_user_id && await env.DB.prepare("SELECT id FROM admin_accounts WHERE role='owner' AND discord_user_id=?").bind(old.discord_user_id).first())return json({error:'システム管理者は削除できません'},403);await revokeInstructorIdentity(env,old.discord_user_id);return json({ok:true});}
  if(old.discord_user_id && old.discord_user_id!==discordId)return json({error:'先に既存連携を解除してください'},409);
  try{const linked=await env.DB.prepare('UPDATE instructors SET discord_user_id=? WHERE id=? AND (? IS NULL OR NOT EXISTS (SELECT 1 FROM instructors x WHERE x.discord_user_id=? AND x.id<>?))').bind(discordId||null,id,discordId||null,discordId||null,id).run();if(!linked.meta.changes)return json({error:'Discord IDが他の教官と重複しています'},409);await env.DB.prepare('DELETE FROM instructor_sessions WHERE instructor_id=?').bind(id).run();return json({ok:true})}catch(_){return json({error:'Discord IDが他の教官と重複しています'},409)}
 }
 if(path==="/api/admin/instructors" && method==="GET"){
   await ensureInstructors(env);
   await ensureInstructorDiscord(env);
   const {results}=await env.DB.prepare("SELECT id,name,instructor_rank,discord_user_id,created_at FROM instructors WHERE discord_user_id IS NOT NULL ORDER BY name COLLATE NOCASE").all();
   return json(results);
 }

 if(path==="/api/admin/instructors" && method==="POST"){
   return json({error:"Discord認証から登録してください"},400);
   await ensureInstructors(env);
   const b=await request.json().catch(()=>({}));
   const name=String(b.name||"").trim();
   const allowedRanks=["研修補佐","教官","上級教官","主任教官","統括教官"];
   const instructorRank=allowedRanks.includes(String(b.instructor_rank||"").trim())?String(b.instructor_rank).trim():"教官";
   if(!name)return json({error:"教官名は必須です"},400);
   try{
     const r=await env.DB.prepare("INSERT INTO instructors(name,instructor_rank) VALUES(?,?)").bind(name,instructorRank).run();
     return json({ok:true,id:r.meta?.last_row_id||null,instructor_rank:instructorRank},201);
   }catch(e){
     const message=String(e?.message||e);
     if(message.toLowerCase().includes("unique"))return json({error:"同じ教官名がすでに登録されています"},409);
     return json({error:"教官を登録できませんでした",detail:message},500);
   }
 }

 let irm=path.match(/^\/api\/admin\/instructors\/(\d+)\/rank$/);
 if(irm && method==="PATCH"){
   await ensureInstructors(env);
   const b=await request.json().catch(()=>({}));
   const allowedRanks=["研修補佐","教官","上級教官","主任教官","統括教官"];
   const instructorRank=String(b.instructor_rank||"").trim();
   if(!allowedRanks.includes(instructorRank))return json({error:"教官ランクが不正です"},400);
   const r=await env.DB.prepare("UPDATE instructors SET instructor_rank=? WHERE id=?").bind(instructorRank,Number(irm[1])).run();
   if(Number(r.meta?.changes||0)<1)return json({error:"教官が見つかりません"},404);
   return json({ok:true,instructor_rank:instructorRank});
 }

 let im=path.match(/^\/api\/admin\/instructors\/(\d+)$/);
 if(im && method==="DELETE"){
   await ensureInstructors(env);
   await ensureInstructorDiscord(env);const old=await env.DB.prepare('SELECT discord_user_id FROM instructors WHERE id=?').bind(Number(im[1])).first();
   if(old?.discord_user_id){const owner=await env.DB.prepare("SELECT id FROM admin_accounts WHERE role='owner' AND discord_user_id=?").bind(old.discord_user_id).first();if(owner)return json({error:'システム管理者は削除できません'},403);await revokeInstructorIdentity(env,old.discord_user_id);await teacherRegistrationSchema(env);await env.DB.prepare("DELETE FROM teacher_registration_tokens WHERE discord_id=?").bind(old.discord_user_id).run();}
   // Preserve archived instructor and historical records.
   return json({ok:true});
 }

 if(path==="/api/admin/programs" && method==="GET"){
   await ensureTrainingPrograms(env);
   const {results:programs}=await env.DB.prepare(`
     SELECT
       p.*,
       COALESCE(NULLIF(TRIM(t.title),''), p.name) AS display_name,
       COALESCE(t.description, p.description, '') AS display_description,
       COALESCE(NULLIF(TRIM(t.min_instructor_rank),''),'教官') AS min_instructor_rank
     FROM training_programs p
     LEFT JOIN trainings t ON t.id=p.training_id
     ORDER BY p.sort_order,p.id
   `).all();
   const {results:steps}=await env.DB.prepare(`
     SELECT ps.id,ps.program_id,ps.training_id,ps.step_order,t.title,t.description,t.instructor
     FROM training_program_steps ps JOIN trainings t ON t.id=ps.training_id
     ORDER BY ps.program_id,ps.step_order,ps.id
   `).all();
   return json(programs.map(p=>({...p,steps:steps.filter(s=>Number(s.program_id)===Number(p.id))})));
 }

 if(path==="/api/admin/programs" && method==="POST"){
   await ensureTrainingPrograms(env);
   const b=await request.json().catch(()=>({}));
   const name=String(b.name||"").trim();
   const description=String(b.description||"").trim();
   const minInstructorRank=normalizeInstructorRankServer(b.min_instructor_rank||"教官");
   if(!name)return json({error:"研修名は必須です"},400);

   const tr=await env.DB.prepare(`
     INSERT INTO trainings(title,description,training_date,start_time,capacity,instructor,location,min_instructor_rank)
     VALUES(?,?,?,?,?,?,?,?)
   `).bind(name,description,"2099-12-31","00:00",999,"","",minInstructorRank).run();
   const trainingId=Number(tr.meta?.last_row_id||0);

   const mx=await env.DB.prepare("SELECT COALESCE(MAX(sort_order),0) n FROM training_programs").first();
   const r=await env.DB.prepare("INSERT INTO training_programs(name,description,training_id,sort_order) VALUES(?,?,?,?)")
     .bind(name,description,trainingId,Number(mx?.n||0)+1).run();
   return json({ok:true,id:r.meta?.last_row_id||null,training_id:trainingId},201);
 }
 let pmove=path.match(/^\/api\/admin\/programs\/(\d+)\/move$/);
 if(pmove && method==="POST"){
   await ensureTrainingPrograms(env);
   const b=await request.json().catch(()=>({}));
   const dir=Number(b.direction)===-1?-1:1;
   const cur=await env.DB.prepare("SELECT id,sort_order FROM training_programs WHERE id=?").bind(Number(pmove[1])).first();
   if(!cur)return json({error:"研修プログラムが見つかりません"},404);
   const other=await env.DB.prepare(
     dir<0
      ?"SELECT id,sort_order FROM training_programs WHERE sort_order<? ORDER BY sort_order DESC,id DESC LIMIT 1"
      :"SELECT id,sort_order FROM training_programs WHERE sort_order>? ORDER BY sort_order ASC,id ASC LIMIT 1"
   ).bind(Number(cur.sort_order||0)).first();
   if(!other)return json({ok:true});
   await env.DB.batch([
     env.DB.prepare("UPDATE training_programs SET sort_order=? WHERE id=?").bind(other.sort_order,cur.id),
     env.DB.prepare("UPDATE training_programs SET sort_order=? WHERE id=?").bind(cur.sort_order,other.id)
   ]);
   return json({ok:true});
 }

 let pm=path.match(/^\/api\/admin\/programs\/(\d+)$/);
 if(pm && method==="PATCH"){
   await ensureTrainingPrograms(env);
   const id=Number(pm[1]);
   const b=await request.json().catch(()=>({}));
   const name=String(b.name||"").trim();
   const description=String(b.description||"").trim();
   const minInstructorRank=normalizeInstructorRankServer(b.min_instructor_rank||"教官");
   if(!name)return json({error:"研修名は必須です"},400);
   const p=await env.DB.prepare("SELECT id,training_id FROM training_programs WHERE id=?").bind(id).first();
   if(!p)return json({error:"研修プログラムが見つかりません"},404);
   await env.DB.prepare("UPDATE training_programs SET name=?,description=? WHERE id=?").bind(name,description,id).run();
   if(p.training_id){
     await env.DB.prepare("UPDATE trainings SET title=?,description=?,min_instructor_rank=? WHERE id=?").bind(name,description,minInstructorRank,Number(p.training_id)).run();
   }
   return json({ok:true,name,description,min_instructor_rank:minInstructorRank});
 }
 pm=path.match(/^\/api\/admin\/programs\/(\d+)$/);
 if(pm && method==="DELETE"){
   await ensureTrainingPrograms(env);
   const p=await env.DB.prepare("SELECT training_id FROM training_programs WHERE id=?").bind(Number(pm[1])).first();
   await env.DB.prepare("DELETE FROM training_program_steps WHERE program_id=?").bind(Number(pm[1])).run();
   await env.DB.prepare("DELETE FROM training_programs WHERE id=?").bind(Number(pm[1])).run();
   if(p?.training_id){
     await env.DB.prepare("DELETE FROM reservations WHERE training_id=?").bind(Number(p.training_id)).run();
     await env.DB.prepare("DELETE FROM trainings WHERE id=?").bind(Number(p.training_id)).run();
   }
   return json({ok:true});
 }

 pm=path.match(/^\/api\/admin\/programs\/(\d+)\/create-training$/);
 if(pm && method==="POST"){
   await ensureTrainingPrograms(env);
   await ensureInstructors(env);
   const programId=Number(pm[1]);
   const program=await env.DB.prepare("SELECT id FROM training_programs WHERE id=?").bind(programId).first();
   if(!program)return json({error:"研修プログラムが見つかりません"},404);

   const b=await request.json().catch(()=>({}));
   const title=String(b.title||"").trim();
   const description=String(b.description||"").trim();
   const instructor=String(b.instructor||"").trim();
   if(!title)return json({error:"研修名は必須です"},400);

   if(instructor){
     const validInstructor=await env.DB.prepare("SELECT id FROM instructors WHERE discord_user_id IS NOT NULL AND lower(trim(name))=lower(trim(?))").bind(instructor).first();
     if(!validInstructor)return json({error:"選択した教官が登録されていません"},400);
   }

   const max=await env.DB.prepare("SELECT COALESCE(MAX(step_order),0) n FROM training_program_steps WHERE program_id=?").bind(programId).first();
   const nextOrder=Number(max?.n||0)+1;

   // Existing trainings schema has required date/time/capacity, but UI no longer uses them.
   const insert=await env.DB.prepare(`
     INSERT INTO trainings(category,title,description,training_date,start_time,end_time,capacity,instructor,location)
     VALUES(?,?,?,?,?,?,?,?,?)
   `).bind(
     "一般研修",title,description,"2099-12-31","00:00","",999,instructor,""
   ).run();

   const trainingId=Number(insert.meta?.last_row_id||0);
   if(!trainingId)return json({error:"研修の作成に失敗しました"},500);

   try{
     await env.DB.prepare("INSERT INTO training_program_steps(program_id,training_id,step_order) VALUES(?,?,?)")
       .bind(programId,trainingId,nextOrder).run();
   }catch(e){
     await env.DB.prepare("DELETE FROM trainings WHERE id=?").bind(trainingId).run();
     return json({error:"プログラムへの追加に失敗しました",detail:String(e?.message||e)},500);
   }

   return json({ok:true,training_id:trainingId,step_order:nextOrder},201);
 }

 pm=path.match(/^\/api\/admin\/programs\/(\d+)\/steps$/);
 if(pm && method==="POST"){
   await ensureTrainingPrograms(env);
   const b=await request.json().catch(()=>({}));
   const trainingId=Number(b.training_id);
   if(!trainingId)return json({error:"研修を選択してください"},400);
   const exists=await env.DB.prepare("SELECT id FROM training_program_steps WHERE training_id=?").bind(trainingId).first();
   if(exists)return json({error:"この研修はすでに別のプログラムに入っています"},409);
   const max=await env.DB.prepare("SELECT COALESCE(MAX(step_order),0) n FROM training_program_steps WHERE program_id=?").bind(Number(pm[1])).first();
   await env.DB.prepare("INSERT INTO training_program_steps(program_id,training_id,step_order) VALUES(?,?,?)")
     .bind(Number(pm[1]),trainingId,Number(max.n||0)+1).run();
   return json({ok:true},201);
 }

 let sm=path.match(/^\/api\/admin\/program-steps\/(\d+)$/);
 if(sm && method==="DELETE"){
   await ensureTrainingPrograms(env);
   const step=await env.DB.prepare("SELECT program_id,step_order FROM training_program_steps WHERE id=?").bind(Number(sm[1])).first();
   if(step){
     await env.DB.prepare("DELETE FROM training_program_steps WHERE id=?").bind(Number(sm[1])).run();
     await env.DB.prepare("UPDATE training_program_steps SET step_order=step_order-1 WHERE program_id=? AND step_order>?")
       .bind(step.program_id,step.step_order).run();
   }
   return json({ok:true});
 }

 sm=path.match(/^\/api\/admin\/program-steps\/(\d+)\/move$/);
 if(sm && method==="POST"){
   await ensureTrainingPrograms(env);
   const b=await request.json().catch(()=>({}));
   const dir=Number(b.direction)===-1?-1:1;
   const cur=await env.DB.prepare("SELECT id,program_id,step_order FROM training_program_steps WHERE id=?").bind(Number(sm[1])).first();
   if(!cur)return json({error:"ステップが見つかりません"},404);
   const targetOrder=Number(cur.step_order)+dir;
   const other=await env.DB.prepare("SELECT id FROM training_program_steps WHERE program_id=? AND step_order=?").bind(cur.program_id,targetOrder).first();
   if(!other)return json({ok:true});
   await env.DB.batch([
     env.DB.prepare("UPDATE training_program_steps SET step_order=0 WHERE id=?").bind(cur.id),
     env.DB.prepare("UPDATE training_program_steps SET step_order=? WHERE id=?").bind(cur.step_order,other.id),
     env.DB.prepare("UPDATE training_program_steps SET step_order=? WHERE id=?").bind(targetOrder,cur.id)
   ]);
   return json({ok:true});
 }

 if(path==="/api/admin/trainings" && method==="GET"){
   await ensureReservationInstructor(env);
   const {results}=await env.DB.prepare(`
     SELECT t.*,
       COALESCE(SUM(CASE WHEN r.status IN ('pending','reserved') THEN 1 ELSE 0 END),0) active_count,
       COALESCE(SUM(CASE WHEN r.status='pending' THEN 1 ELSE 0 END),0) pending_count
     FROM trainings t LEFT JOIN reservations r ON r.training_id=t.id
     GROUP BY t.id ORDER BY t.training_date DESC,t.start_time DESC
   `).all(); return json(results);
 }

 if(path==="/api/admin/trainings" && method==="POST"){
   try{
     const b=await request.json();
     if(!b.title || !b.training_date || !b.start_time) return json({error:"研修名・日付・開始時刻は必須です"},400);
     try{
       await env.DB.prepare("INSERT INTO trainings(category,title,description,training_date,start_time,end_time,capacity,instructor,location) VALUES(?,?,?,?,?,?,?,?,?)")
       .bind(b.category||"基礎研修",b.title,b.description||"",b.training_date,b.start_time,b.end_time||"",b.capacity||10,b.instructor||"",b.location||"").run();
     }catch(e){
       const em=String(e?.message||e||"");
       if(/no column named category|has no column named category/i.test(em)){
         await env.DB.prepare("INSERT INTO trainings(title,description,training_date,start_time,end_time,capacity,instructor,location) VALUES(?,?,?,?,?,?,?,?)")
         .bind(b.title,b.description||"",b.training_date,b.start_time,b.end_time||"",b.capacity||10,b.instructor||"",b.location||"").run();
       }else throw e;
     }
     return json({ok:true},201);
   }catch(e){
     return json({error:"D1保存エラー: "+String(e?.message||e)},500);
   }
 }

 let m=path.match(/^\/api\/admin\/trainings\/(\d+)$/);
 if(m && method==="PUT"){
   try{
     const b=await request.json();
     if(!b.title || !b.training_date || !b.start_time) return json({error:"研修名・日付・開始時刻は必須です"},400);
     try{
       await env.DB.prepare("UPDATE trainings SET category=?,title=?,description=?,training_date=?,start_time=?,end_time=?,capacity=?,instructor=?,location=? WHERE id=?")
       .bind(b.category||"基礎研修",b.title,b.description||"",b.training_date,b.start_time,b.end_time||"",b.capacity||10,b.instructor||"",b.location||"",Number(m[1])).run();
     }catch(e){
       const em=String(e?.message||e||"");
       if(/no such column: category|no column named category|has no column named category/i.test(em)){
         await env.DB.prepare("UPDATE trainings SET title=?,description=?,training_date=?,start_time=?,end_time=?,capacity=?,instructor=?,location=? WHERE id=?")
         .bind(b.title,b.description||"",b.training_date,b.start_time,b.end_time||"",b.capacity||10,b.instructor||"",b.location||"",Number(m[1])).run();
       }else throw e;
     }
     return json({ok:true});
   }catch(e){
     return json({error:"D1保存エラー: "+String(e?.message||e)},500);
   }
 }
 if(m && method==="DELETE"){
   await ensureTrainingPrograms(env);
   const oldStep=await env.DB.prepare("SELECT program_id,step_order FROM training_program_steps WHERE training_id=?").bind(Number(m[1])).first();
   await env.DB.prepare("DELETE FROM training_program_steps WHERE training_id=?").bind(Number(m[1])).run();
   if(oldStep)await env.DB.prepare("UPDATE training_program_steps SET step_order=step_order-1 WHERE program_id=? AND step_order>?").bind(oldStep.program_id,oldStep.step_order).run();
   await env.DB.prepare("DELETE FROM reservations WHERE training_id=?").bind(Number(m[1])).run();
   await env.DB.prepare("DELETE FROM trainings WHERE id=?").bind(Number(m[1])).run(); return json({ok:true});
 }

 m=path.match(/^\/api\/admin\/trainings\/(\d+)\/reservations$/);
 if(m && method==="GET"){
   await ensureReservationPreferredSchedule(env);
   await ensureReservationInstructor(env);
   const {results}=await env.DB.prepare("SELECT * FROM reservations WHERE training_id=? ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'reserved' THEN 1 ELSE 2 END, created_at").bind(Number(m[1])).all(); return json(results);
 }

 const examRetryMatch=path.match(/^\/api\/admin\/reservations\/(\d+)\/exam-pass-notify$/);
 if(examRetryMatch && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   const result=await safeExamPassNotify(env,Number(examRetryMatch[1]));
   return json(result,result.ok?200:409);
 }
 let undoCompletedMatch=path.match(/^\/api\/admin\/reservations\/(\d+)\/undo-completed$/);
 if(undoCompletedMatch && method==="POST"){
   if(!(await isAdmin()))return json({error:"unauthorized"},401);
   await ensureReservationInstructor(env);
   await ensureReservationPreferredSchedule(env);
   await ensureReservationNotifications(env);

   const reservationId=Number(undoCompletedMatch[1]);
   const before=await env.DB.prepare(`
     SELECT
       r.id,r.status,r.discord_id,r.player_name,r.training_id,
       COALESCE(r.note,'') AS note,
       COALESCE(r.assigned_instructor,'') AS assigned_instructor,
       COALESCE(t.title,'研修') AS title
     FROM reservations r
     LEFT JOIN trainings t ON t.id=r.training_id
     WHERE r.id=?
   `).bind(reservationId).first();

   if(!before)return json({error:"対象の研修記録が見つかりません"},404);
   if(String(before.status||"")!=="completed"){
     return json({error:"この記録は現在「受講済み」ではありません。画面を更新してからもう一度お試しください。"},409);
   }

   const isRecognition=
     String(before.note||"")==="途中参加による既修了認定" ||
     String(before.assigned_instructor||"")==="既修了認定";
   const orientation=isOrientationTitle(before.title||"");
   let action="reserved";

   if(isRecognition){
     await env.DB.prepare("DELETE FROM reservations WHERE id=? AND status='completed'").bind(reservationId).run();
     action="recognition_removed";
   }else if(orientation){
     await env.DB.prepare("DELETE FROM reservations WHERE id=? AND status='completed'").bind(reservationId).run();
     action="orientation_uncompleted";
   }else{
     await env.DB.prepare(`
       UPDATE reservations
       SET status='retake',
           completed_at='',
           exam_result='',
           exam_score=NULL,
           pending_announce_sent_at='',
           note=CASE
             WHEN trim(COALESCE(note,''))='' THEN '修了取消・再申請可'
             ELSE note || ' / 修了取消・再申請可'
           END
       WHERE id=? AND status='completed'
     `).bind(reservationId).run();
     action="reapply_enabled";
   }

   if(oldInstructor!==assigned || oldDate!==confirmedDate || oldTime!==confirmedTime || previousStatus!==b.status){
     const lines=['🚓 **担当研修のお知らせ**',String(before.title||'研修'),'研修生：'+String(before.player_name||''),'日時：'+(newDateTime||'未定'),'状態：'+String(b.status)];
     if(assigned)await notifyInstructor(env,assigned,lines);
     if(oldInstructor && oldInstructor!==assigned)await notifyInstructor(env,oldInstructor,['🚓 **担当変更のお知らせ**',String(before.title||'研修'),'担当から外れました。']);
   }
   await refreshTraineeFullCompletionByDiscord(env,String(before.discord_id||""));

   return json({
     ok:true,
     action,
     status:action==="reapply_enabled"?"retake":"removed",
     reapply_enabled:action==="reapply_enabled",
     message:
       action==="recognition_removed"
         ?"既修了認定を取り消しました。未修了として進捗を再計算しました。"
       :action==="orientation_uncompleted"
         ?"オリエンテーションを「未」に戻しました。"
         :"受講済みを取り消しました。研修生はこの研修を再申請できます。",
     dm_sent:false
   });
 }

 m=path.match(/^\/api\/admin\/reservations\/(\d+)$/);
 if(m && method==="DELETE"){
   await ensureWrittenExam326(env);
   await env.DB.batch([env.DB.prepare("DELETE FROM written_exam_attempts326 WHERE reservation_id=?").bind(Number(m[1])),env.DB.prepare("DELETE FROM reservations WHERE id=?").bind(Number(m[1]))]);
   return json({ok:true});
 }
 if(m && method==="PATCH"){
   await ensureReservationInstructor(env);
   await ensureReservationPreferredSchedule(env);
   await ensureReservationNotifications(env);
   await ensureInstructors(env);

   const reservationId=Number(m[1]);
   const before=await env.DB.prepare(`
     SELECT r.status,r.discord_id,r.player_name,r.assigned_instructor,r.exam_result,r.exam_score,
            r.confirmed_date,r.confirmed_time,r.confirmed_preference,
            r.preferred_date,r.preferred_time,r.preferred_date2,r.preferred_time2,r.preferred_date3,r.preferred_time3,
            t.title
     FROM reservations r
     LEFT JOIN trainings t ON t.id=r.training_id
     WHERE r.id=?
   `).bind(reservationId).first();
   if(!before)return json({error:"予約が見つかりません"},404);

   const b=await request.json().catch(()=>({}));

   if(b.start_training===true){
     const current=await env.DB.prepare(`
       SELECT id,status,confirmed_date,confirmed_time,
              COALESCE(training_started_at,'') AS training_started_at
       FROM reservations
       WHERE id=?
     `).bind(reservationId).first();

     if(!current)return json({error:"予約が見つかりません"},404);
     if(String(current.status||"")!=="reserved"){
       return json({error:"予約確定中の研修だけ開始できます",detail:"現在の状態: "+String(current.status||"未設定")},409);
     }
     if(!String(current.confirmed_date||"").trim() || !String(current.confirmed_time||"").trim()){
       return json({error:"確定日時が設定されていません"},409);
     }
     if(String(current.training_started_at||"").trim()){
       return json({ok:true,already_started:true,training_started_at:current.training_started_at});
     }

     const startedAt=new Date().toISOString();
     const updated=await env.DB.prepare(
       "UPDATE reservations SET training_started_at=? WHERE id=? AND status='reserved' AND trim(COALESCE(training_started_at,''))=''"
     ).bind(startedAt,reservationId).run();

     if(Number(updated?.meta?.changes||0)<1){
       const after=await env.DB.prepare(
         "SELECT COALESCE(training_started_at,'') AS training_started_at FROM reservations WHERE id=?"
       ).bind(reservationId).first();
       if(String(after?.training_started_at||"").trim()){
         return json({ok:true,already_started:true,training_started_at:after.training_started_at});
       }
       return json({error:"研修開始を保存できませんでした",detail:"D1更新件数が0件でした"},409);
     }

     return json({ok:true,training_started_at:startedAt});
   }

   if(!['pending','reserved','completed','retake','absent','cancelled'].includes(b.status))return json({error:"invalid status"},400);

   const assigned=String(b.assigned_instructor||"").trim();
   const confirmedPreference=Number(b.confirmed_preference||0);
   const reapproveAlternative=b.reapprove_alternative===true;
   const finalExam=isFinalEmploymentExamTitle(before.title);
   const violationTest=isViolationTestTitle(before.title);
   const patrolPracticalExam=isPatrolPracticalExamTitle(before.title);
   const judgementExam=finalExam||violationTest||writtenExamKind327(before.title)==='academic';
   const rawExamResult=String(b.exam_result||"").trim();
   let examResult=rawExamResult;
   const examScoreRaw=b.exam_score;
   let examScore=(examScoreRaw===null || examScoreRaw===undefined || examScoreRaw==="")?null:Number(examScoreRaw);

   if(judgementExam&&["completed","retake"].includes(b.status)){
     await ensureWrittenExam326(env);
     const examAttempt=await writtenExamExpire326(env,await writtenExamAttempt326(env,reservationId));
     const examKind=writtenExamKind327(before.title);
     if(examAttempt&&String(examAttempt.exam_kind||"recruitment")!==examKind)return json({error:"試験区分が受験記録と一致しません"},409);
     const examSettings=await writtenExamSettings326(env,examKind);
     const onlineRequired=!!examAttempt||(examSettings.config.enabled&&String(before.status)!=="completed");
     if(onlineRequired){
       const actor=await getAdminAccount();
       if(!(await writtenExamCanManage326(env,actor,before)))return json({error:writtenExamLabel327(examKind)+"の担当教官または管理者のみ判定できます"},403);
       if(b.status==="completed"&&(!examAttempt||examAttempt.status!=="graded"))return json({error:writtenExamLabel327(examKind)+"の採点を確定してから合格処理してください"},409);
       if(examAttempt?.status==="graded"){
         examScore=Number(examAttempt.score);
         if(b.status==="completed"&&examScore<Number(examAttempt.pass_score))return json({error:"筆記試験が合格点に達していません"},409);
       }
     }
   }

   if(patrolPracticalExam){
     if(b.status==="completed") examResult="pass";
     else if(b.status==="retake") examResult="fail";
     else examResult="";
   }

   if(judgementExam && (b.status==="completed" || b.status==="retake")){
     if(!["pass","fail"].includes(examResult))return json({error:"合格・不合格を選択してください"},400);
     if(examResult==="pass" && b.status!=="completed")return json({error:"合格判定は受講済みとして保存してください"},400);
     if(examResult==="fail" && b.status!=="retake")return json({error:"不合格判定は再受講として保存してください"},400);
     if(judgementExam && examScore!==null && (!Number.isInteger(examScore) || examScore<0 || examScore>100))return json({error:"得点は0〜100の整数で入力してください"},400);
   }

   if(b.status==="reserved" && ![1,2,3].includes(confirmedPreference))return json({error:"承認する希望日時を選択してください"},400);
   if(b.status==="reserved" && !assigned)return json({error:"担当教官を選択してください"},400);

   if(assigned){
     const ok=await env.DB.prepare("SELECT id FROM instructors WHERE discord_user_id IS NOT NULL AND lower(trim(name))=lower(trim(?))").bind(assigned).first();
     if(!ok)return json({error:"登録されていない教官です"},400);
   }

   let confirmedDate="",confirmedTime="",confirmedPref=0;

   if(b.status==="reserved"){
     const row=await env.DB.prepare("SELECT preferred_date,preferred_time,preferred_date2,preferred_time2,preferred_date3,preferred_time3 FROM reservations WHERE id=?").bind(reservationId).first();
     if(!row)return json({error:"予約が見つかりません"},404);
     const map={1:[row.preferred_date,row.preferred_time],2:[row.preferred_date2,row.preferred_time2],3:[row.preferred_date3,row.preferred_time3]};
     const chosen=map[confirmedPreference]||["",""];
     confirmedDate=String(chosen[0]||"").trim();
     confirmedTime=String(chosen[1]||"").trim();
     if(!confirmedDate||!confirmedTime)return json({error:"選択した希望日時が入力されていません"},400);
     confirmedPref=confirmedPreference;

     if(reapproveAlternative){
       if(String(before.status||"")!=="reserved"){
         return json({error:"予約確定済みの研修だけ別候補で再承認できます"},409);
       }
       if(Number(before.confirmed_preference||0)===confirmedPref){
         return json({error:"現在の確定日時とは別の候補を選択してください"},400);
       }
       const candidateMs=Date.parse(confirmedDate+"T"+confirmedTime.slice(0,5)+":00+09:00");
       if(!Number.isFinite(candidateMs) || candidateMs<=Date.now()){
         return json({error:"再承認する候補は現在時刻より後の日時を選択してください"},400);
       }
     }
   }else{
     const existing=await env.DB.prepare("SELECT confirmed_date,confirmed_time,confirmed_preference FROM reservations WHERE id=?").bind(reservationId).first();
     confirmedDate=String(existing?.confirmed_date||"");
     confirmedTime=String(existing?.confirmed_time||"");
     confirmedPref=Number(existing?.confirmed_preference||0);
   }

   const previousStatus=String(before.status||"");
   let completedAt="";
   if(b.status==="completed" && previousStatus!=="completed"){
     const jst=new Date(Date.now()+9*60*60*1000);
     completedAt=[
       jst.getUTCFullYear(),
       String(jst.getUTCMonth()+1).padStart(2,"0"),
       String(jst.getUTCDate()).padStart(2,"0")
     ].join("-");
   }

   const updates=[];
   if(b.handoff && ['completed','retake'].includes(b.status)){
     const [level,memo,important]=handoffValues(b.handoff);
     if(level||memo||important){
       await ensureHandoff320(env);await ensureTraineeProfiles(env);
       const actor=await getAdminAccount();if(!actor)return json({error:'ログインが必要です'},401);
       const profiles=(await env.DB.prepare("SELECT id FROM trainee_profiles WHERE discord_id=? AND trim(COALESCE(discord_id,''))<>''").bind(String(before.discord_id||'')).all()).results||[];
       if(profiles.length!==1)return json({error:'引き継ぎ先の研修生を特定できません。カルテを確認してください'},409);
       updates.push(env.DB.prepare('INSERT INTO handoff320(profile_id,actor,at,training,level,memo,important) VALUES(?,?,?,?,?,?,?)').bind(profiles[0].id,String(actor.display_name||actor.username||'教官'),new Date().toISOString(),String(before.title||'研修'),level,memo,important));
     }
   }
   if(completedAt){
     updates.push(env.DB.prepare("UPDATE reservations SET status=?,assigned_instructor=?,confirmed_date=?,confirmed_time=?,confirmed_preference=?,completed_at=?,exam_result=?,exam_score=? WHERE id=?")
       .bind(b.status,assigned,confirmedDate,confirmedTime,confirmedPref,completedAt,(judgementExam||patrolPracticalExam)?examResult:"",judgementExam?examScore:null,reservationId));
   }else{
     updates.push(env.DB.prepare("UPDATE reservations SET status=?,assigned_instructor=?,confirmed_date=?,confirmed_time=?,confirmed_preference=?,exam_result=?,exam_score=? WHERE id=?")
       .bind(b.status,assigned,confirmedDate,confirmedTime,confirmedPref,(judgementExam||patrolPracticalExam)?examResult:"",judgementExam?examScore:null,reservationId));
   }

   if(finalExam){
     const nextResult=String(examResult||'');
     if(String(before.exam_result||'')!==nextResult || (before.exam_score??null)!==examScore){
       const actor=await getAdminAccount();if(!actor)return json({error:'ログインが必要です'},401);
       const reason=String(b.exam_reason||'').trim().slice(0,500);
       if(before.exam_result && !reason)return json({error:'変更理由を入力してください'},400);
       await ensureExamAudit321(env);
       updates.push(examAuditStatement321(env,reservationId,actor,before,nextResult,examScore,reason));
     }
   }
   await env.DB.batch(updates);

   const examPassNotification=finalExam && examResult==="pass" && b.status==="completed" ? await safeExamPassNotify(env,reservationId):null;
   let dmResult={ok:false,skipped:true};
   const oldDate=String(before.confirmed_date||"");
   const oldTime=String(before.confirmed_time||"");
   const oldInstructor=String(before.assigned_instructor||"");
   const oldDateTime=[oldDate,oldTime].filter(Boolean).join(" ");
   const newDateTime=[confirmedDate,confirmedTime].filter(Boolean).join(" ");
   const reservedDetailsChanged=
     previousStatus==="reserved" &&
     b.status==="reserved" &&
     (
       oldDate!==confirmedDate ||
       oldTime!==confirmedTime ||
       oldInstructor!==assigned ||
       Number(before.confirmed_preference||0)!==confirmedPref
     );
   const reservationConfirmationChanged=
     b.status==="reserved" &&
     (
       previousStatus!=="reserved" ||
       (reapproveAlternative && reservedDetailsChanged)
     );

   if(finalExam && ["pass","fail"].includes(examResult) && previousStatus!==b.status){
     dmResult=await sendFinalEmploymentExamResultDM(env,{
       discord_user_id:String(before.discord_id||""),
       player_name:String(before.player_name||"研修生"),
       training_title:String(before.title||"本採用試験"),
       exam_result:examResult,
       exam_score:examScore
     });
   }else if(violationTest && ["pass","fail"].includes(examResult) && previousStatus!==b.status){
     dmResult=await sendViolationTestResultDM(env,{
       discord_user_id:String(before.discord_id||""),
       player_name:String(before.player_name||"研修生"),
       training_title:String(before.title||"違反テスト"),
       exam_result:examResult
     });
   }else if(b.status==="reserved" && previousStatus!=="reserved"){
     dmResult=await sendReservationConfirmedDM(env,{
       discord_user_id:String(before.discord_id||""),
       training_title:String(before.title||"研修"),
       confirmed_datetime:newDateTime,
       assigned_instructor:assigned
     });
   }else if(reapproveAlternative && reservedDetailsChanged){
     dmResult=await sendReservationReapprovedDM(env,{
       discord_user_id:String(before.discord_id||""),
       training_title:String(before.title||"研修"),
       old_datetime:oldDateTime,
       new_datetime:newDateTime,
       assigned_instructor:assigned
     });
   }else if(reservedDetailsChanged){
     dmResult=await sendReservationChangedDM(env,{
       discord_user_id:String(before.discord_id||""),
       training_title:String(before.title||"研修"),
       old_datetime:oldDateTime,
       new_datetime:newDateTime,
       old_instructor:oldInstructor,
       new_instructor:assigned
     });
   }else if(b.status==="cancelled" && previousStatus!=="cancelled"){
     dmResult=await sendReservationCancelledDM(env,{
       discord_user_id:String(before.discord_id||""),
       training_title:String(before.title||"研修"),
       confirmed_datetime:oldDateTime||newDateTime,
       assigned_instructor:oldInstructor||assigned
     });
   }else if((b.status==="completed" || b.status==="retake" || b.status==="absent") && previousStatus!==b.status){
     dmResult=await sendReservationStatusDM(env,{
       discord_user_id:String(before.discord_id||""),
       status:b.status,
       training_title:String(before.title||"研修"),
       confirmed_datetime:newDateTime,
       assigned_instructor:assigned
     });
   }

   await refreshTraineeFullCompletionByDiscord(env,String(before.discord_id||""));

   let discordAnnouncementResult={ok:false,skipped:true};
   if(reservationConfirmationChanged && assigned && confirmedDate && confirmedTime){
     discordAnnouncementResult=await sendConfirmedReservationDiscordAnnouncement(env,{
       training_title:String(before.title||"研修"),
       player_name:String(before.player_name||"研修生"),
       confirmed_datetime:newDateTime,
       assigned_instructor:assigned
     });
   }

   return json({
     ok:true,
     discord_announcement_sent:!!discordAnnouncementResult.ok,
     discord_announcement_skipped:!!discordAnnouncementResult.skipped,
     confirmed_date:confirmedDate,
     confirmed_time:confirmedTime,
     confirmed_preference:confirmedPref,
     exam_result:(judgementExam||patrolPracticalExam)?examResult:"",
     exam_score:finalExam?examScore:null,
     reapproved:reapproveAlternative && reservedDetailsChanged,
     exam_pass_notification:examPassNotification,
     dm_sent:!!dmResult.ok,
     dm_skipped:!!dmResult.skipped
   });
 }

 if(path==="/api/admin/github/upload-zip-contents" && method==="POST"){
   if(!(await isOwnerAdmin()))return json({error:"システム管理者のみ利用できます"},403);
   if(!env.GITHUB_TOKEN)return json({error:"Cloudflareに GITHUB_TOKEN が設定されていません"},500);

   const form=await request.formData();
   const files=form.getAll("files").filter(f=>f && typeof f.arrayBuffer==="function");
   const paths=form.getAll("paths").map(x=>String(x||"").replace(/^\/+/,""));
   const message=String(form.get("message")||"admin zip update").trim().slice(0,120);

   if(!files.length)return json({error:"ZIP内ファイルがありません"},400);
   if(files.length!==paths.length)return json({error:"ZIPファイル情報が一致しません"},400);
   if(files.length>30)return json({error:"一度に更新できるファイルは30個までです"},413);

   let total=0;
   for(const f of files)total+=Number(f.size||0);
   if(total>10*1024*1024)return json({error:"展開後の合計サイズは10MB以下にしてください"},413);

   for(const p of paths){
     if(!p || p.endsWith("/") || p.split("/").some(x=>x===".."||x===""))return json({error:"ZIP内の保存先パスが不正です"},400);
     if(p.startsWith(".git/") || p===".git")return json({error:".git 配下は更新できません"},400);
   }

   const repo=env.GITHUB_REPO || "yuuji0628/lomita-police-training-reservation";
   const branch=env.GITHUB_BRANCH || "main";
   const base="https://api.github.com/repos/"+repo;
   const headers={
     "authorization":"Bearer "+env.GITHUB_TOKEN,
     "accept":"application/vnd.github+json",
     "x-github-api-version":"2022-11-28",
     "user-agent":"lomita-training-admin",
     "content-type":"application/json"
   };

   const updated=[];
   for(let i=0;i<files.length;i++){
     const file=files[i], target=paths[i];
     const encodedPath=target.split("/").map(encodeURIComponent).join("/");
     const currentRes=await fetch(base+"/contents/"+encodedPath+"?ref="+encodeURIComponent(branch),{headers});
     let sha="";
     if(currentRes.ok){
       const current=await currentRes.json().catch(()=>({}));
       sha=current.sha||"";
     }else if(currentRes.status!==404){
       const err=await currentRes.json().catch(()=>({}));
       return json({error:(err.message||"GitHub上の現在ファイルを確認できません")+" : "+target},currentRes.status);
     }

     const bytes=new Uint8Array(await file.arrayBuffer());
     let binary="";
     for(let o=0;o<bytes.length;o+=0x8000){
       binary+=String.fromCharCode(...bytes.subarray(o,o+0x8000));
     }
     const body={
       message:message+" ["+(i+1)+"/"+files.length+"]",
       content:btoa(binary),
       branch
     };
     if(sha)body.sha=sha;

     const putRes=await fetch(base+"/contents/"+encodedPath,{
       method:"PUT",headers,body:JSON.stringify(body)
     });
     const result=await putRes.json().catch(()=>({}));
     if(!putRes.ok)return json({error:(result.message||"GitHub更新に失敗しました")+" : "+target},putRes.status);
     updated.push(target);
   }
   return json({ok:true,updated:updated.length,files:updated});
 }

if(path==="/api/admin/github/upload-worker" && method==="POST"){
   if(!(await isOwnerAdmin()))return json({error:"システム管理者のみ利用できます"},403);
   if(!env.GITHUB_TOKEN) return json({error:"Cloudflareに GITHUB_TOKEN が設定されていません"},500);
   const form=await request.formData();
   const file=form.get("file");
   if(!file || typeof file.arrayBuffer!=="function") return json({error:"JSファイルがありません"},400);
   if(file.size>5*1024*1024) return json({error:"5MB以下のJSファイルにしてください"},413);

   const repo=env.GITHUB_REPO || "yuuji0628/lomita-police-training-reservation";
   const branch=env.GITHUB_BRANCH || "main";
   const base="https://api.github.com/repos/"+repo;
   const headers={
     "authorization":"Bearer "+env.GITHUB_TOKEN,
     "accept":"application/vnd.github+json",
     "x-github-api-version":"2022-11-28",
     "user-agent":"lomita-training-admin",
     "content-type":"application/json"
   };

   const currentRes=await fetch(base+"/contents/worker.js?ref="+encodeURIComponent(branch),{headers});
   const current=await currentRes.json().catch(()=>({}));
   if(!currentRes.ok) return json({error:current.message||"現在のworker.jsを取得できません"},currentRes.status);

   const bytes=new Uint8Array(await file.arrayBuffer());
   let binary="";
   for(let i=0;i<bytes.length;i+=0x8000){
     binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
   }

   const putRes=await fetch(base+"/contents/worker.js",{
     method:"PUT",
     headers,
     body:JSON.stringify({
       message:"admin: update worker.js",
       content:btoa(binary),
       sha:current.sha,
       branch
     })
   });
   const result=await putRes.json().catch(()=>({}));
   if(!putRes.ok) return json({error:result.message||"worker.jsを更新できませんでした"},putRes.status);

   return json({ok:true,commit_sha:result.commit?.sha||"",path:"worker.js"});
 }

 if(path==="/api/admin/github/upload" && method==="POST"){
   if(!(await isOwnerAdmin()))return json({error:"システム管理者のみ利用できます"},403);
   if(!env.GITHUB_TOKEN) return json({error:"Cloudflareに GITHUB_TOKEN が設定されていません"},500);
   const form=await request.formData();
   const files=form.getAll("files").filter(f=>f && typeof f.arrayBuffer==="function");
   let folder=String(form.get("path")||"").trim().replace(/^\/+|\/+$/g,"");
   const message=String(form.get("message")||"admin upload").trim();
   if(!files.length) return json({error:"ファイルがありません"},400);
   if(files.length>20) return json({error:"一度に選択できるのは20ファイルまでです"},400);
   if(files.some(f=>f.size>5*1024*1024)) return json({error:"1ファイル5MB以下にしてください"},413);
   if(files.reduce((n,f)=>n+f.size,0)>12*1024*1024) return json({error:"合計12MB以下にしてください"},413);
   if(folder.includes("..")) return json({error:"保存先フォルダが不正です"},400);
   const repo=env.GITHUB_REPO || "yuuji0628/lomita-police-training-reservation";
   const branch=env.GITHUB_BRANCH || "main";
   const base="https://api.github.com/repos/"+repo;
   const headers={"authorization":"Bearer "+env.GITHUB_TOKEN,"accept":"application/vnd.github+json","x-github-api-version":"2022-11-28","user-agent":"lomita-training-admin","content-type":"application/json"};
   const refRes=await fetch(base+"/git/ref/heads/"+encodeURIComponent(branch),{headers});
   const ref=await refRes.json().catch(()=>({}));
   if(!refRes.ok) return json({error:ref.message||"GitHubブランチ情報を取得できません"},refRes.status);
   const parentSha=ref.object.sha;
   const commitRes=await fetch(base+"/git/commits/"+parentSha,{headers});
   const parent=await commitRes.json().catch(()=>({}));
   if(!commitRes.ok) return json({error:parent.message||"GitHubコミット情報を取得できません"},commitRes.status);
   const tree=[];
   for(const file of files){
     const cleanName=String(file.name||"file").replace(/^\/+/,'');
     if(cleanName.includes("..")) return json({error:"ファイル名が不正です: "+cleanName},400);
     const bytes=new Uint8Array(await file.arrayBuffer()); let binary=""; const chunk=0x8000;
     for(let i=0;i<bytes.length;i+=chunk) binary+=String.fromCharCode(...bytes.subarray(i,i+chunk));
     const blobRes=await fetch(base+"/git/blobs",{method:"POST",headers,body:JSON.stringify({content:btoa(binary),encoding:"base64"})});
     const blob=await blobRes.json().catch(()=>({}));
     if(!blobRes.ok) return json({error:blob.message||("GitHubへ "+cleanName+" を送信できません")},blobRes.status);
     tree.push({path:(folder?folder+"/":"")+cleanName,mode:"100644",type:"blob",sha:blob.sha});
   }
   const treeRes=await fetch(base+"/git/trees",{method:"POST",headers,body:JSON.stringify({base_tree:parent.tree.sha,tree})});
   const newTree=await treeRes.json().catch(()=>({}));
   if(!treeRes.ok) return json({error:newTree.message||"GitHubツリーを作成できません"},treeRes.status);
   const newCommitRes=await fetch(base+"/git/commits",{method:"POST",headers,body:JSON.stringify({message,tree:newTree.sha,parents:[parentSha]})});
   const newCommit=await newCommitRes.json().catch(()=>({}));
   if(!newCommitRes.ok) return json({error:newCommit.message||"GitHubコミットを作成できません"},newCommitRes.status);
   const updateRes=await fetch(base+"/git/refs/heads/"+encodeURIComponent(branch),{method:"PATCH",headers,body:JSON.stringify({sha:newCommit.sha,force:false})});
   const updated=await updateRes.json().catch(()=>({}));
   if(!updateRes.ok) return json({error:updated.message||"GitHubブランチを更新できません"},updateRes.status);
   return json({ok:true,count:files.length,commit:newCommit.sha,paths:tree.map(x=>x.path)});
 }

 if(path==="/api/admin/github/build-status" && method==="GET"){
   const repo=env.GITHUB_REPO || "yuuji0628/lomita-police-training-reservation";
   const branch=env.GITHUB_BRANCH || "main";
   const base="https://api.github.com/repos/"+repo;
   const publicHeaders={"accept":"application/vnd.github+json","x-github-api-version":"2022-11-28","user-agent":"lomita-training-admin"};
   const latestRes=await fetch(base+"/commits/"+encodeURIComponent(branch),{headers:publicHeaders});
   const latest=await latestRes.json().catch(()=>({}));
   if(!latestRes.ok)return json({error:latest.message||"最新コミットを取得できません"},latestRes.status);
   const sha=latest.sha;
   const [checksRes,statusRes]=await Promise.all([
     fetch(base+"/commits/"+sha+"/check-runs?per_page=30",{headers:publicHeaders}),
     fetch(base+"/commits/"+sha+"/status",{headers:publicHeaders})
   ]);
   const checksData=checksRes.ok?await checksRes.json():{check_runs:[]};
   const statusData=statusRes.ok?await statusRes.json():{state:"pending",statuses:[]};
   const checks=(checksData.check_runs||[]).map(c=>({name:c.name||"Check",status:c.status,conclusion:c.conclusion,label:c.status!=="completed"?"処理中":({success:"成功",neutral:"成功",skipped:"スキップ",failure:"失敗",cancelled:"キャンセル",timed_out:"タイムアウト",action_required:"要確認"}[c.conclusion]||"完了")}));
   const statuses=(statusData.statuses||[]).map(s=>({name:s.context||"Status",status:s.state,conclusion:s.state,label:({success:"成功",pending:"処理中",failure:"失敗",error:"エラー"}[s.state]||s.state)}));
   const all=[...checks,...statuses];
   const bad=all.some(x=>["failure","cancelled","timed_out","action_required","error"].includes(x.conclusion));
   const running=all.some(x=>x.status!=="completed" && !["success","failure","error"].includes(x.status));
   const good=all.length>0 && all.every(x=>["success","neutral","skipped"].includes(x.conclusion)||x.status==="success");
   const state=bad?"failure":running?"building":good?"success":"waiting";
   const summary=state==="waiting"?"Cloudflareのチェック開始待ち":state==="building"?"自動デプロイを実行中":state==="success"?"最新コミットのチェック完了":"最新コミットのチェックでエラー";
   return json({state,summary,sha,message:(latest.commit?.message||"").split("\n")[0],updated_at:latest.commit?.committer?.date||null,checks:all});
 }

 return new Response("Not Found",{status:404});
}


function jstParts(date=new Date()){
  const j=new Date(date.getTime()+9*60*60*1000);
  return {y:j.getUTCFullYear(),m:String(j.getUTCMonth()+1).padStart(2,"0"),d:String(j.getUTCDate()).padStart(2,"0")};
}
async function runSameDayReminder(env){
  await ensureReservationPreferredSchedule(env);
  await ensureReservationNotifications(env);
  const now=Date.now(),p=jstParts(new Date(now)),today=`${p.y}-${p.m}-${p.d}`;
  const q=await env.DB.prepare(`
    SELECT r.id,r.discord_id,r.confirmed_date,r.confirmed_time,r.assigned_instructor,
           r.same_day_reminder_sent_at,t.title
    FROM reservations r LEFT JOIN trainings t ON t.id=r.training_id
    WHERE r.status='reserved' AND r.confirmed_date=? AND COALESCE(r.confirmed_time,'')<>''
    ORDER BY r.confirmed_time,r.id
  `).bind(today).all();
  const rows=Array.isArray(q?.results)?q.results:[];
  let sent=0,failed=0;
  for(const r of rows){
    const [hh,mm]=String(r.confirmed_time||"").split(":").map(Number);
    if(!Number.isFinite(hh)||!Number.isFinite(mm))continue;
    const targetUtc=Date.UTC(Number(p.y),Number(p.m)-1,Number(p.d),hh-9,mm,0);
    const diff=targetUtc-now;
    if(diff>0 && diff<=2*60*60*1000 && !String(r.same_day_reminder_sent_at||"")){
      const result=await sendDiscordDM(env,String(r.discord_id||""),[
        "🔔 **本日の研修リマインドです**","",
        "**研修**："+String(r.title||"研修"),
        "**日時**："+[r.confirmed_date,r.confirmed_time].filter(Boolean).join(" "),
        "**担当教官**："+String(r.assigned_instructor||"未設定"),"",
        "開始時刻が近づいています。時間に余裕を持ってご参加ください。"
      ]);
      if(result.ok){
        sent++;
        await env.DB.prepare("UPDATE reservations SET same_day_reminder_sent_at=? WHERE id=?").bind(new Date().toISOString(),Number(r.id)).run();
      }else failed++;
    }
  }
  return {date:today,total:rows.length,sent,failed};
}

function combineJstDateTime(date,time){
  const d=String(date||"").trim();
  const t=String(time||"").trim();
  if(!d)return null;
  const hhmm=/^\d{2}:\d{2}/.test(t)?t.slice(0,5):"23:59";
  const ms=Date.parse(d+"T"+hhmm+":00+09:00");
  return Number.isFinite(ms)?ms:null;
}

function latestPreferenceInfo(r){
  const candidates=[
    [r.preferred_date,r.preferred_time,1],
    [r.preferred_date2,r.preferred_time2,2],
    [r.preferred_date3,r.preferred_time3,3]
  ].filter(x=>String(x[0]||"").trim());

  let latest=null;
  for(const [date,time,index] of candidates){
    const ms=combineJstDateTime(date,time);
    if(ms===null)continue;
    if(!latest || ms>latest.ms){
      latest={ms,date:String(date),time:String(time||""),index};
    }
  }
  return latest;
}

async function runExpiredPendingReservations(env){
  await ensureReservationInstructor(env);
  await ensureReservationPreferredSchedule(env);
  await ensureReservationNotifications(env);

  const q=await env.DB.prepare(`
    SELECT
      r.id,r.training_id,r.player_name,r.discord_id,
      r.preferred_date,r.preferred_time,
      r.preferred_date2,r.preferred_time2,
      r.preferred_date3,r.preferred_time3,
      COALESCE(t.title,'研修') AS training_title
    FROM reservations r
    LEFT JOIN trainings t ON t.id=r.training_id
    WHERE r.status='pending'
      AND trim(COALESCE(r.assigned_instructor,''))=''
    ORDER BY r.id ASC
    LIMIT 100
  `).all();

  const now=Date.now();
  const rows=Array.isArray(q?.results)?q.results:[];
  const expired=[];

  for(const row of rows){
    const latest=latestPreferenceInfo(row);
    if(!latest || now<=latest.ms)continue;

    const updated=await env.DB.prepare(`
      UPDATE reservations
      SET status='expired',
          pending_announce_sent_at=''
      WHERE id=? AND status='pending'
    `).bind(Number(row.id)).run();

    if(Number(updated?.meta?.changes||0)<1)continue;

    expired.push({
      ...row,
      last_preference:String(latest.date||"")+(latest.time?" "+String(latest.time):"")
    });

    await sendReservationExpiredDM(env,{
      discord_user_id:String(row.discord_id||""),
      training_title:String(row.training_title||"研修")
    });
  }

  if(expired.length){
    await sendExpiredPendingDiscordAnnouncement(env,expired);
  }

  return {ok:true,expired:expired.length};
}

async function ensureOrientationAnnouncementLog(env){
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS orientation_announcement_log(
      hour_bucket TEXT PRIMARY KEY,
      sent_at TEXT NOT NULL
    )
  `).run();
}

async function sendOrientationPendingDiscordAnnouncement(env,rows){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
  if(!webhook)return {ok:false,skipped:true,reason:"webhook_not_configured"};

  const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
  const mention=roleId?`<@&${roleId}> `:"";
  const names=rows.slice(0,10).map((x,i)=>`${i+1}. ${String(x.player_name||"研修生")}`);
  if(rows.length>10)names.push(`ほか ${rows.length-10}名`);

  const content=[
    `${mention}📘 **オリエンテーション確認のお知らせ**`,
    "",
    `オリエンテーションが「未」の研修生が **${rows.length}名** います。`,
    "",
    ...names,
    "",
    "**オリエンテーションを実施した場合は、実施した講師が管理画面から担当教官を選択して「済」にしてください。**"
  ].join("\n");

  try{
    const r=await fetch(webhook,{
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify({
        content,
        allowed_mentions:roleId?{roles:[roleId]}:{parse:[]}
      })
    });
    return {ok:r.ok,status:r.status};
  }catch(err){
    return {ok:false,error:String(err?.message||err)};
  }
}

async function runOrientationPendingAnnouncement(env){
  await ensureTraineeProfiles(env);
  await ensureTrainingPrograms(env);
  await ensureOrientationAnnouncementLog(env);

  const orientation=await getOrientationTraining(env);
  if(!orientation?.training_id)return {ok:true,total:0,sent:0,skipped:true};

  const hourStart=new Date();
  const bucketHour=Math.floor(hourStart.getUTCHours()/3)*3;
  hourStart.setUTCHours(bucketHour,0,0,0);
  const hourBucket=hourStart.toISOString();

  const already=await env.DB.prepare(
    "SELECT hour_bucket FROM orientation_announcement_log WHERE hour_bucket=?"
  ).bind(hourBucket).first();
  if(already)return {ok:true,total:0,sent:0,duplicate_hour:true};

  const q=await env.DB.prepare(`
    SELECT p.id,p.player_name,p.discord_id,p.login_name
    FROM trainee_profiles p
    WHERE NOT EXISTS (
      SELECT 1
      FROM reservations r
      WHERE r.training_id=?
        AND r.status='completed'
        AND lower(trim(COALESCE(r.discord_id,'')))=
            lower(trim(COALESCE(p.discord_id,p.login_name,p.player_name,'')))
    )
    ORDER BY p.player_name COLLATE NOCASE
  `).bind(Number(orientation.training_id)).all();

  const rows=Array.isArray(q?.results)?q.results:[];
  if(!rows.length)return {ok:true,total:0,sent:0};

  const result=await sendOrientationPendingDiscordAnnouncement(env,rows);
  if(!result.ok)return {ok:false,total:rows.length,sent:0,status:result.status||0};

  await env.DB.prepare(
    "INSERT OR REPLACE INTO orientation_announcement_log(hour_bucket,sent_at) VALUES(?,?)"
  ).bind(hourBucket,new Date().toISOString()).run();

  return {ok:true,total:rows.length,sent:rows.length};
}

async function runPendingApprovalAnnouncement(env){
  await ensureReservationInstructor(env);
  await ensureReservationPreferredSchedule(env);
  await ensureReservationNotifications(env);

  // 通知過多を防ぐため、3時間枠ごとに1回だけ送る。
  // 例: 00-02時 / 03-05時 / 06-08時 ...
  const bucketStart=new Date();
  const bucketHour=Math.floor(bucketStart.getUTCHours()/3)*3;
  bucketStart.setUTCHours(bucketHour,0,0,0);
  const currentHourStart=bucketStart.toISOString();

  const q=await env.DB.prepare(`
    SELECT
      r.id,r.player_name,r.preferred_date,r.preferred_time,
      r.preferred_date2,r.preferred_time2,r.preferred_date3,r.preferred_time3,
      COALESCE(t.title,'研修') AS training_title,
      COALESCE(r.pending_announce_sent_at,'') AS pending_announce_sent_at
    FROM reservations r
    LEFT JOIN trainings t ON t.id=r.training_id
    WHERE r.status='pending'
      AND trim(COALESCE(r.assigned_instructor,''))=''
      AND (
        COALESCE(r.pending_announce_sent_at,'')=''
        OR r.pending_announce_sent_at<?
      )
    ORDER BY r.id ASC
    LIMIT 10
  `).bind(currentHourStart).all();

  const rows=Array.isArray(q?.results)?q.results:[];
  if(!rows.length)return {ok:true,total:0,sent:0};

  const result=await sendPendingApprovalDiscordAnnouncement(env,rows);
  if(!result.ok)return {ok:false,total:rows.length,sent:0,status:result.status||0};

  const sentAt=new Date().toISOString();
  for(const row of rows){
    await env.DB.prepare("UPDATE reservations SET pending_announce_sent_at=? WHERE id=?")
      .bind(sentAt,Number(row.id)).run();
  }

  return {ok:true,total:rows.length,sent:rows.length};
}


async function ensureInstructorReminderLog(env){
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS instructor_reminder_log(
      reservation_id INTEGER NOT NULL,
      reminder_type TEXT NOT NULL,
      sent_at TEXT NOT NULL,
      PRIMARY KEY(reservation_id,reminder_type)
    )
  `).run();
}

async function sendInstructorChannelReminder(env,row,type){
  const webhook=String(env.DISCORD_TRAINING_WEBHOOK_URL||"").trim();
  if(!webhook)return {ok:false,skipped:true,reason:"webhook_not_configured"};

  const roleId=String(env.DISCORD_TRAINING_ROLE_ID||"").trim();
  const mention=roleId?`<@&${roleId}> `:"";
  const typeMap={
    before30:["🕒","研修開始30分前です","30分後に研修開始です。担当教官は準備状況をご確認ください。"],
    before10:["⏰","研修開始10分前です","まもなく研修開始です。担当教官は研修開始の準備をお願いします。"],
    start:["🚨","研修開始時刻です","研修開始時刻になりました。担当教官は開始状況をご確認ください。"],
    late10:["🔴","研修開始が確認できません","開始予定から10分経過しています。担当教官または管理者は「研修開始」ボタンを確認してください。"]
  };
  const m=typeMap[type]||["🔔","研修のお知らせ","研修予定をご確認ください。"];
  const dt=[row.confirmed_date,row.confirmed_time].filter(Boolean).join(" ");

  const content=[
    `${mention}${m[0]} **${m[1]}**`,
    "",
    `**研修**：${String(row.training_title||"研修")}`,
    `**研修生**：${String(row.player_name||"研修生")}`,
    `**開始日時**：${dt||"未設定"}`,
    `**担当教官**：${String(row.assigned_instructor||"未設定")}`,
    "",
    m[2]
  ].join("\n");

  try{
    const r=await fetch(webhook,{
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify({
        content,
        allowed_mentions:roleId?{roles:[roleId]}:{parse:[]}
      })
    });
    return {ok:r.ok,status:r.status};
  }catch(err){
    return {ok:false,error:String(err?.message||err)};
  }
}

async function runInstructorChannelReminders(env){
  await ensureReservationPreferredSchedule(env);
  await ensureReservationNotifications(env);
  await ensureInstructorReminderLog(env);

  const now=Date.now();
  const p=jstParts(new Date(now));
  const today=`${p.y}-${p.m}-${p.d}`;

  const q=await env.DB.prepare(`
    SELECT
      r.id,
      r.player_name,
      r.confirmed_date,
      r.confirmed_time,
      r.assigned_instructor,
      r.status,
      COALESCE(r.training_started_at,'') AS training_started_at,
      COALESCE(t.title,'研修') AS training_title
    FROM reservations r
    LEFT JOIN trainings t ON t.id=r.training_id
    WHERE r.status='reserved'
      AND r.confirmed_date=?
      AND trim(COALESCE(r.confirmed_time,''))<>''
      AND trim(COALESCE(r.assigned_instructor,''))<>''
    ORDER BY r.confirmed_time,r.id
  `).bind(today).all();

  const rows=Array.isArray(q?.results)?q.results:[];
  let sent=0,failed=0;

  for(const row of rows){
    const target=combineJstDateTime(row.confirmed_date,row.confirmed_time);
    if(target===null)continue;
    const diff=target-now;

    let type="";
    // 5分cronで拾えるよう、各通知の受付窓を重複しないように分ける
    if(diff>15*60*1000 && diff<=35*60*1000)type="before30";
    else if(diff>0 && diff<=15*60*1000)type="before10";
    else if(diff<=0 && diff>-10*60*1000)type="start";
    else if(diff<=-10*60*1000 && diff>-30*60*1000 && !String(row.training_started_at||"").trim())type="late10";
    else continue;

    const exists=await env.DB.prepare(
      "SELECT 1 AS ok FROM instructor_reminder_log WHERE reservation_id=? AND reminder_type=?"
    ).bind(Number(row.id),type).first();
    if(exists)continue;

    const result=await sendInstructorChannelReminder(env,row,type);
    if(result.ok){
      await env.DB.prepare(
        "INSERT OR IGNORE INTO instructor_reminder_log(reservation_id,reminder_type,sent_at) VALUES(?,?,?)"
      ).bind(Number(row.id),type,new Date().toISOString()).run();
      sent++;
    }else{
      failed++;
    }
  }

  return {date:today,total:rows.length,sent,failed};
}

async function runTrainingReminder(env){
  await ensureReservationPreferredSchedule(env);
  await ensureReservationNotifications(env);

  const nowJst=new Date(Date.now()+9*60*60*1000);
  const tomorrowJst=new Date(nowJst.getTime()+24*60*60*1000);
  const y=tomorrowJst.getUTCFullYear();
  const m=String(tomorrowJst.getUTCMonth()+1).padStart(2,"0");
  const d=String(tomorrowJst.getUTCDate()).padStart(2,"0");
  const targetDate=`${y}-${m}-${d}`;

  const q=await env.DB.prepare(`
    SELECT r.id,r.discord_id,r.confirmed_date,r.confirmed_time,r.assigned_instructor,
           r.reminder_sent_at,t.title
    FROM reservations r
    LEFT JOIN trainings t ON t.id=r.training_id
    WHERE r.status='reserved'
      AND r.confirmed_date=?
      AND COALESCE(r.reminder_sent_at,'')=''
    ORDER BY r.confirmed_time,r.id
  `).bind(targetDate).all();

  const rows=Array.isArray(q?.results)?q.results:[];
  let sent=0,failed=0;

  for(const r of rows){
    const result=await sendDiscordDM(env,String(r.discord_id||""),[
      "⏰ **研修前日のリマインドです**",
      "",
      "**研修**："+String(r.title||"研修"),
      "**日時**："+[r.confirmed_date,r.confirmed_time].filter(Boolean).join(" "),
      "**担当教官**："+String(r.assigned_instructor||"未設定"),
      "",
      "明日の研修です。時間に余裕を持ってご参加ください。"
    ]);

    if(result.ok){
      sent++;
      await env.DB.prepare("UPDATE reservations SET reminder_sent_at=? WHERE id=?")
        .bind(new Date().toISOString(),Number(r.id)).run();
    }else{
      failed++;
    }
  }
  return {target_date:targetDate,total:rows.length,sent,failed};
}

async function graduateStats383(env){
 await ensureTraineeProfiles(env);await ensureTrainingPrograms(env);await ensureReservationNotifications(env);
 const profiles=(await env.DB.prepare("SELECT id,player_name,discord_id,login_name,date(created_at,'+9 hours') AS start_date,all_completed_at FROM trainee_profiles").all()).results||[];
 const required=(await env.DB.prepare("SELECT DISTINCT training_id FROM training_programs WHERE COALESCE(active,1)=1 AND training_id IS NOT NULL").all()).results||[];
 const history=(await env.DB.prepare("SELECT discord_id,training_id,status,completed_at,confirmed_date FROM reservations ORDER BY id DESC").all()).results||[];
 const valid=v=>{const d=String(v||'').trim().slice(0,10);const ms=Date.parse(d+'T00:00:00Z');return Number.isFinite(ms)&&new Date(ms).toISOString().slice(0,10)===d&&d<=jstTodayYmd()?d:''};
 const byKey=new Map();for(const h of history){const k=String(h.discord_id||'').trim().toLowerCase();if(!k)continue;if(!byKey.has(k))byKey.set(k,new Map());const m=byKey.get(k);if(!m.has(Number(h.training_id)))m.set(Number(h.training_id),h);}
 const rows=[];for(const p of profiles){const k=String(p.discord_id||p.login_name||p.player_name||'').trim().toLowerCase(),m=byKey.get(k);const matches=required.map(x=>m?.get(Number(x.training_id)));const saved=valid(p.all_completed_at);if(!(required.length&&matches.every(x=>x?.status==='completed'))&&!saved)continue;
 const dates=matches.filter(x=>x?.status==='completed').map(x=>valid(x.completed_at)||valid(x.confirmed_date));const known=dates.filter(Boolean).sort();const end=dates.length===required.length&&dates.length&&dates.every(Boolean)?known.at(-1):saved;let start=valid(p.start_date),source='登録日',reason='';
 if(!start||(end&&start>end)){const first=known[0];if(first&&end&&first<=end&&known.length>=2){start=first;source='最初の修了記録（参考値）';}else{reason=start?'登録日が修了日より後':'登録日不明';start='';}}
 if(!end)reason='修了日不明';const diff=start&&end?calendarDaysBetweenYmd(start,end):null;rows.push({id:p.id,name:p.player_name,start,end:end||'',days:diff!==null&&diff>=0?diff:null,source,reason});}
 return {total:profiles.length,rows};
}
async function stats318(env,start,end){
 await ensureReservationNotifications(env);await ensureTraineeProfiles(env);
 const rows=(await env.DB.prepare("SELECT t.id,t.title,COUNT(r.id) attempts,SUM(CASE WHEN r.status='completed' THEN 1 ELSE 0 END) passed,COUNT(DISTINCT lower(trim(r.discord_id))) people FROM trainings t LEFT JOIN reservations r ON r.training_id=t.id AND r.status IN ('completed','retake') AND substr(COALESCE(NULLIF(r.completed_at,''),r.confirmed_date),1,10)>=? AND substr(COALESCE(NULLIF(r.completed_at,''),r.confirmed_date),1,10)<? GROUP BY t.id,t.title ORDER BY t.id").bind(start,end).all()).results||[];
 const g=(await graduateStats383(env)).rows.filter(x=>x.end>=start&&x.end<end),d=g.map(x=>x.days).filter(Number.isFinite);const graduates={n:g.length,days:d.length?d.reduce((a,b)=>a+b,0)/d.length:null};return {rows,graduates};
}
async function monthly318(env){
 const now=new Date(Date.now()+9*3600000);if(now.getUTCDate()!==1||now.getUTCHours()<9)return;
 const end=now.toISOString().slice(0,7)+'-01',start=new Date(Date.UTC(now.getUTCFullYear(),now.getUTCMonth()-1,1)).toISOString().slice(0,10),hook=env.DISCORD_TRAINING_WEBHOOK_URL;if(!hook)return;
 await env.DB.prepare('CREATE TABLE IF NOT EXISTS monthly318(month TEXT PRIMARY KEY,sent_at TEXT)').run();
 if(await env.DB.prepare('SELECT 1 FROM monthly318 WHERE month=?').bind(start).first())return;
 const d=await stats318(env,start,end),attempts=d.rows.reduce((a,b)=>a+Number(b.attempts||0),0),passed=d.rows.reduce((a,b)=>a+Number(b.passed||0),0);
 const content='LOMITA POLICE 月間研修活動報告 '+start.slice(0,7)+'\n受講件数：'+attempts+'\n修了件数：'+passed+'\n全研修修了者：'+d.graduates.n+'名\n平均修了日数：'+(d.graduates.days==null?'集計なし':Number(d.graduates.days).toFixed(1)+'日');
 const r=await fetch(hook,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({content,allowed_mentions:{parse:[]}})});if(!r.ok)throw Error('monthly report HTTP '+r.status);await env.DB.prepare('INSERT OR IGNORE INTO monthly318 VALUES(?,?)').bind(start,new Date().toISOString()).run();
}
async function backup318(env,manual=false){
 if(!env.BACKUPS)throw Error('BACKUPS R2 binding required');
 const day=jstTodayYmd(),key='training/'+day+(manual?'-'+Date.now():'')+'.json';if(!manual&&await env.BACKUPS.head(key))return key;
 const tables=(await env.DB.prepare("SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND sql IS NOT NULL").all()).results||[];
 const data={version:APP_VERSION,created_at:new Date().toISOString(),tables:[]};for(const t of tables){const name='"'+t.name.replaceAll('"','""')+'"';const rows=(await env.DB.prepare('SELECT * FROM '+name).all()).results||[];data.tables.push({...t,rows});}await env.BACKUPS.put(key,JSON.stringify(data),{httpMetadata:{contentType:'application/json'}});return key;
}

async function scheduled(event,env,ctx){
  const cron=String(event?.cron||"");
  const task=(async()=>{
    const maintenance=await getMaintenanceState(env);
    if(cron!=="*/5 * * * *"){try{await cleanupSessions324(env)}catch(e){console.error('session cleanup failed',String(e))}}
    if(maintenance.enabled){
      if(cron!=="*/5 * * * *"&&env.BACKUPS)try{await backup318(env)}catch(e){console.error('backup failed',String(e))}
      return;
    }
    try{await runWrittenExamTimeouts326(env)}catch(e){console.error("written exam expiration failed",String(e))}
    // 5分ごと：担当教官向けの研修開始リマインドを確認
    if(cron==="*/5 * * * *"){
      await runInstructorChannelReminders(env);
      return;
    }

    // 1時間ごと：既存の定期処理
    try{await monthly318(env);}catch(e){console.error("monthly report failed",String(e));}
    if(env.BACKUPS)try{await backup318(env);}catch(e){console.error("backup failed",String(e));}
    try{await runTrainingDeadlineNotices(env);}catch(e){console.error("deadline notices failed",e);}
    try{await runStalledTraining3171(env);}catch(e){console.error("stalled notices failed",e);}
    await resetExpiredTrainingCycles(env);
    await runTrainingReminder(env);
    await runSameDayReminder(env);
    await runExpiredPendingReservations(env);
    await runPendingApprovalAnnouncement(env);
    await runOrientationPendingAnnouncement(env);

    // 毎日18:00 JST：翌日分の空き時間未登録教官を自動催促
    await runDailyAvailabilityReminder(env);

    // 念のため毎時処理でも開始リマインドを確認
    await runInstructorChannelReminders(env);
  })();
  if(ctx && typeof ctx.waitUntil==="function")ctx.waitUntil(task);
  else await task;
}

async function ensureAudit317(env){await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_audit317(id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL,actor TEXT NOT NULL,role TEXT NOT NULL,method TEXT NOT NULL,path TEXT NOT NULL,http_status INTEGER NOT NULL)").run();}
async function auditedHandle317(request,env,ctx){
 const path=new URL(request.url).pathname;
 if(!path.startsWith('/api/admin/')||!['POST','PUT','PATCH','DELETE'].includes(request.method)||['/api/admin/login','/api/admin/logout','/api/admin/setup'].includes(path))return handle(request,env,ctx);
 const actor=await individualAdminSession(request,env)||await instructorSession(request,env);
 if(!actor)return handle(request,env,ctx);
 const response=await handle(request,env,ctx);
 try{await ensureAudit317(env);await env.DB.prepare('INSERT INTO admin_audit317(at,actor,role,method,path,http_status) VALUES(?,?,?,?,?,?)').bind(new Date().toISOString(),String(actor.display_name||actor.name||actor.username||'')+' (#'+actor.id+')',actor.role||'instructor',request.method,path,response.status).run();}catch(e){console.error('audit write failed',String(e));}
 return response;
}
async function maintenanceFetch324(request,env,ctx){
 try{
  const denied=await maintenanceDenied324(request,env);
  if(denied)return denied;
  const response=await auditedHandle317(request,env,ctx);
  if(response.status>=500&&response.status!==503){const task=logSystemError324(env,request,response.status);if(ctx?.waitUntil)ctx.waitUntil(task);else await task}
  return response;
 }catch(e){
  console.error('request failed',String(e));
  const task=logSystemError324(env,request,500);if(ctx?.waitUntil)ctx.waitUntil(task);else await task;
  return json({error:'システム処理に失敗しました'},500);
 }
}
export default { fetch: maintenanceFetch324, scheduled };
