import 'dotenv/config';
import express from 'express';
import http from 'node:http';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import nodemailer from 'nodemailer';
import session from 'express-session';
import pg from 'pg';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { Server } from 'socket.io';
import { readFile } from 'node:fs/promises';

const { Pool } = pg;
if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET) {
  console.error('DATABASE_URL ve SESSION_SECRET ortam değişkenleri gerekli. .env.example dosyasını inceleyin.');
  process.exit(1);
}
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized:false } : false });
await pool.query(await readFile(new URL('./schema.sql', import.meta.url), 'utf8'));

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors:{ origin:false } });
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy:false }));
app.use(express.json({limit:'20kb'}));
app.use(express.static('public'));
app.get('/yonetim',(req,res)=>res.sendFile(new URL('./public/admin.html',import.meta.url).pathname));
const PgSessionStore = (await import('connect-pg-simple')).default(session);
const sessionMiddleware = session({
  store: new PgSessionStore({ pool, tableName:'session', createTableIfMissing:true }),
  secret:process.env.SESSION_SECRET, resave:false, saveUninitialized:false,
  cookie:{ httpOnly:true, sameSite:'lax', secure:process.env.NODE_ENV==='production', maxAge:7*24*60*60*1000 }
});
app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);
const authLimit=rateLimit({windowMs:15*60*1000,limit:20,standardHeaders:true,legacyHeaders:false});
const mailConfigured = !!(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS && process.env.MAIL_FROM);
const mailer = mailConfigured ? nodemailer.createTransport({host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),secure:process.env.SMTP_SECURE==='true',auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}}) : null;
const siteUrl = (process.env.APP_URL || '').replace(/\/$/,'');
const makeToken = () => crypto.randomBytes(32).toString('hex');
const tokenHash = token => crypto.createHash('sha256').update(token).digest('hex');
async function sendAccountMail(to,subject,html){
 if(!mailer || !siteUrl) throw new Error('E-posta gönderimi yapılandırılmamış. Render ortam değişkenlerini kontrol edin.');
 await mailer.sendMail({from:process.env.MAIL_FROM,to,subject,html});
}
async function createAccountToken(userId,type){
 const token=makeToken(), hash=tokenHash(token);
 await pool.query('DELETE FROM account_tokens WHERE user_id=$1 AND token_type=$2',[userId,type]);
 await pool.query("INSERT INTO account_tokens(user_id,token_hash,token_type,expires_at) VALUES($1,$2,$3,NOW()+($4::int * INTERVAL '1 minute'))",[userId,hash,type,type==='verify'?60*24:30]);
 return token;
}
const dayStart = () => { const d=new Date(); d.setUTCHours(0,0,0,0); return d; };
const hashIp = ip => crypto.createHmac('sha256',process.env.SESSION_SECRET).update(ip||'unknown').digest('hex');
const cleanUser = u => ({id:u.id,username:u.username,role:u.role,created_at:u.created_at,link_limit:u.link_limit,ip_link_limit:u.ip_link_limit});
async function me(req){ if(!req.session.userId)return null;
 const r=await pool.query('SELECT * FROM users WHERE id=$1',[req.session.userId]);
 return r.rows[0]||null; }
const roles={member:0,vip:1,moderator:2,admin:3,owner:4};
function requireAuth(req,res,next){ me(req).then(u=>{if(!u)return res.status(401).json({error:'Giriş yapmalısınız.'});req.user=u;next();}).catch(next); }
function requireStaff(min='moderator'){return (req,res,next)=>{if(roles[req.user.role]<roles[min])return res.status(403).json({error:'Bu işlem için yetkiniz yok.'});next();};}
async function logAction(actor,target,action,details={}){await pool.query('INSERT INTO moderation_logs(actor_id,target_id,action,details) VALUES($1,$2,$3,$4)',[actor.id,target||null,action,JSON.stringify(details)]);}
app.get('/api/health',(_,res)=>res.json({status:'ok',app:'NEXORA'}));
app.post('/api/register',authLimit,async(req,res,next)=>{try{
 const {username,email,password}=req.body||{};
 if(!/^[a-zA-Z0-9_]{3,24}$/.test(username||''))return res.status(400).json({error:'Kullanıcı adı 3-24 karakter; harf, rakam ve _ içermeli.'});
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email||''))return res.status(400).json({error:'Geçerli e-posta girin.'});
 if(typeof password!=='string'||password.length<10)return res.status(400).json({error:'Şifre en az 10 karakter olmalı.'});
 if(!mailer||!siteUrl)return res.status(503).json({error:'E-posta doğrulaması henüz yapılandırılmamış. Yönetici SMTP ayarlarını tamamlamalı.'});
 const count=await pool.query('SELECT COUNT(*)::int n FROM users');
 const role=count.rows[0].n===0?'owner':'member';
 const hash=await bcrypt.hash(password,12);
 const r=await pool.query('INSERT INTO users(username,email,password_hash,role,email_verification_required) VALUES($1,$2,$3,$4,TRUE) RETURNING id,username,email,role',[username,email.toLowerCase(),hash,role]);
 const token=await createAccountToken(r.rows[0].id,'verify');
 const url=`${siteUrl}/api/verify-email?token=${token}`;
 await sendAccountMail(r.rows[0].email,'NEXORA e-posta adresini doğrula',`<div style="font-family:Arial;max-width:560px;margin:auto;color:#172033"><h1>NEXORA</h1><h2>Hesabını doğrula</h2><p>Merhaba ${username}, e-posta adresini doğrulamak için aşağıdaki bağlantıya tıkla. Bağlantı 24 saat geçerlidir.</p><p><a href="${url}" style="display:inline-block;background:#6557e8;color:white;padding:14px 22px;border-radius:10px;text-decoration:none">E-postamı doğrula</a></p><p>Bu işlemi sen yapmadıysan bu e-postayı yok sayabilirsin.</p></div>`);
 res.json({ok:true,verificationRequired:true,message:'Hesabın oluşturuldu. Giriş yapmadan önce e-posta kutundaki doğrulama bağlantısına tıkla.'});
 }catch(e){if(e.code==='23505')return res.status(409).json({error:'Kullanıcı adı veya e-posta kullanımda.'});next(e);}});
app.get('/api/verify-email',async(req,res,next)=>{try{
 const token=String(req.query.token||'');if(!/^[a-f0-9]{64}$/.test(token))return res.status(400).send('Doğrulama bağlantısı geçersiz.');
 const r=await pool.query("SELECT * FROM account_tokens WHERE token_hash=$1 AND token_type='verify' AND expires_at>NOW()",[tokenHash(token)]);
 if(!r.rowCount)return res.status(400).send('Doğrulama bağlantısı geçersiz veya süresi dolmuş.');
 await pool.query('UPDATE users SET email_verified_at=NOW(),email_verification_required=FALSE WHERE id=$1',[r.rows[0].user_id]);await pool.query('DELETE FROM account_tokens WHERE user_id=$1 AND token_type=$2',[r.rows[0].user_id,'verify']);
 res.send('<!doctype html><meta charset="utf-8"><title>NEXORA</title><body style="font-family:Arial;background:#090b16;color:white;display:grid;place-items:center;min-height:90vh"><div style="text-align:center"><h1>NEXORA</h1><h2>E-posta adresin doğrulandı.</h2><p>Artık giriş yapabilirsin.</p><a style="color:#a99fff" href="/">Giriş sayfasına dön</a></div></body>');
 }catch(e){next(e);}});
app.post('/api/resend-verification',authLimit,async(req,res,next)=>{try{
 const email=String(req.body?.email||'').trim().toLowerCase();const u=(await pool.query('SELECT id,email,username,email_verification_required FROM users WHERE email=$1',[email])).rows[0];
 if(u?.email_verification_required){if(!mailer||!siteUrl)return res.status(503).json({error:'E-posta gönderimi yapılandırılmamış.'});const token=await createAccountToken(u.id,'verify');const url=`${siteUrl}/api/verify-email?token=${token}`;await sendAccountMail(u.email,'NEXORA e-posta doğrulama',`<div style="font-family:Arial"><h1>NEXORA</h1><p>Merhaba ${u.username}, e-posta adresini doğrula:</p><p><a href="${url}">E-postamı doğrula</a></p></div>`);}
 res.json({ok:true,message:'Eğer doğrulama bekleyen bir hesap varsa yeni bağlantı gönderildi.'});
 }catch(e){next(e);}});
app.post('/api/forgot-password',authLimit,async(req,res,next)=>{try{
 const email=String(req.body?.email||'').trim().toLowerCase();const generic='Bu e-posta kayıtlıysa şifre sıfırlama bağlantısı gönderildi.';
 const u=(await pool.query('SELECT id,email FROM users WHERE email=$1',[email])).rows[0];
 if(u){if(!mailer||!siteUrl)return res.status(503).json({error:'Şifre sıfırlama e-postası yapılandırılmamış. Yönetici SMTP ayarlarını tamamlamalı.'});
 const token=await createAccountToken(u.id,'reset');const url=`${siteUrl}/?reset=${token}`;
 await sendAccountMail(u.email,'NEXORA şifre sıfırlama',`<div style="font-family:Arial;max-width:560px;margin:auto;color:#172033"><h1>NEXORA</h1><h2>Şifreni yenile</h2><p>Şifreni yenilemek için aşağıdaki bağlantıyı kullan. Bağlantı 30 dakika geçerlidir.</p><p><a href="${url}" style="display:inline-block;background:#6557e8;color:white;padding:14px 22px;border-radius:10px;text-decoration:none">Şifremi yenile</a></p><p>Bu isteği sen yapmadıysan e-postayı yok say.</p></div>`);
 }
 res.json({ok:true,message:generic});
 }catch(e){next(e);}});
app.post('/api/reset-password',authLimit,async(req,res,next)=>{try{
 const {token,password}=req.body||{};if(!/^[a-f0-9]{64}$/.test(String(token||'')))return res.status(400).json({error:'Sıfırlama bağlantısı geçersiz veya süresi dolmuş.'});
 if(typeof password!=='string'||password.length<10)return res.status(400).json({error:'Yeni şifre en az 10 karakter olmalı.'});
 const t=(await pool.query("SELECT * FROM account_tokens WHERE token_hash=$1 AND token_type='reset' AND expires_at>NOW()",[tokenHash(token)])).rows[0];if(!t)return res.status(400).json({error:'Sıfırlama bağlantısı geçersiz veya süresi dolmuş.'});
 const hash=await bcrypt.hash(password,12);await pool.query('UPDATE users SET password_hash=$1 WHERE id=$2',[hash,t.user_id]);await pool.query('DELETE FROM account_tokens WHERE user_id=$1',[t.user_id]);res.json({ok:true,message:'Şifren yenilendi. Yeni şifrenle giriş yapabilirsin.'});
 }catch(e){next(e);}});
app.post('/api/login',authLimit,async(req,res,next)=>{try{const {email,password}=req.body||{};const r=await pool.query('SELECT * FROM users WHERE email=$1',[String(email||'').toLowerCase()]);const u=r.rows[0];if(!u||!await bcrypt.compare(password||'',u.password_hash))return res.status(401).json({error:'E-posta veya şifre hatalı.'});if(u.email_verification_required)return res.status(403).json({error:'E-posta adresin henüz doğrulanmadı. Gelen kutunu kontrol et.'});if(u.is_banned&&(!u.ban_until||new Date(u.ban_until)>new Date()))return res.status(403).json({error:`Hesap kısıtlandı: ${u.ban_reason||'Yönetici kararı'}`});req.session.userId=u.id;res.json({user:cleanUser(u)});}catch(e){next(e);}});
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/me',async(req,res,next)=>{try{const u=await me(req);res.json({user:u?cleanUser(u):null});}catch(e){next(e);}});
app.get('/api/rooms',async(req,res,next)=>{try{const r=await pool.query('SELECT r.*,u.username creator FROM rooms r LEFT JOIN users u ON u.id=r.created_by ORDER BY r.id');res.json(r.rows);}catch(e){next(e);}});
app.post('/api/rooms',requireAuth,async(req,res,next)=>{try{const {name,description}=req.body||{};if(typeof name!=='string'||name.trim().length<3||name.length>60)return res.status(400).json({error:'Oda adı 3-60 karakter olmalı.'});const r=await pool.query('INSERT INTO rooms(name,description,created_by) VALUES($1,$2,$3) RETURNING *',[name.trim(),String(description||'').slice(0,240),req.user.id]);res.json(r.rows[0]);}catch(e){next(e);}});
app.get('/api/rooms/:id/messages',async(req,res,next)=>{try{const r=await pool.query('SELECT m.id,m.body,m.created_at,m.deleted_at,u.username FROM messages m LEFT JOIN users u ON u.id=m.user_id WHERE room_id=$1 ORDER BY m.id DESC LIMIT 100',[req.params.id]);res.json(r.rows.reverse());}catch(e){next(e);}});
app.post('/api/links',requireAuth,async(req,res,next)=>{try{
 const {url,roomId}=req.body||{};let parsed;try{parsed=new URL(url);}catch{return res.status(400).json({error:'Geçerli bir bağlantı girin.'});}
 if(!['http:','https:'].includes(parsed.protocol))return res.status(400).json({error:'Yalnızca http/https bağlantıları kabul edilir.'});
 const ip=hashIp(req.ip);const start=dayStart();
 const counts=await pool.query(`SELECT COUNT(*) FILTER(WHERE user_id=$1)::int user_count,COUNT(*) FILTER(WHERE ip_hash=$2)::int ip_count FROM link_posts WHERE created_at >= $3`,[req.user.id,ip,start]);
 if(counts.rows[0].user_count>=(req.user.link_limit))return res.status(429).json({error:`Günlük hesap kotanız doldu (${req.user.link_limit}).`});
 if(counts.rows[0].ip_count>=(req.user.ip_link_limit))return res.status(429).json({error:`Bu IP adresinin günlük kotası doldu (${req.user.ip_link_limit}).`});
 const r=await pool.query('INSERT INTO link_posts(user_id,room_id,url,ip_hash) VALUES($1,$2,$3,$4) RETURNING *',[req.user.id,roomId||null,parsed.href,ip]);io.emit('link:new',{id:r.rows[0].id,username:req.user.username,url:parsed.href,created_at:r.rows[0].created_at});res.json(r.rows[0]);
 }catch(e){next(e);}});
app.get('/api/links',async(req,res,next)=>{try{const r=await pool.query('SELECT l.id,l.url,l.created_at,u.username FROM link_posts l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 50');res.json(r.rows);}catch(e){next(e);}});
app.get('/api/admin/users',requireAuth,requireStaff('moderator'),async(req,res,next)=>{try{const r=await pool.query('SELECT id,username,email,role,created_at,is_banned,ban_until,ban_reason,link_limit,ip_link_limit FROM users ORDER BY id DESC LIMIT 500');res.json(r.rows);}catch(e){next(e);}});
app.get('/api/admin/users/:id/history',requireAuth,requireStaff('admin'),async(req,res,next)=>{try{const [m,l,b]=await Promise.all([
 pool.query('SELECT m.id,m.body,m.created_at,m.deleted_at,r.name room FROM messages m LEFT JOIN rooms r ON r.id=m.room_id WHERE m.user_id=$1 ORDER BY m.id DESC LIMIT 300',[req.params.id]),
 pool.query('SELECT id,url,created_at FROM link_posts WHERE user_id=$1 ORDER BY id DESC LIMIT 100',[req.params.id]),
 pool.query('SELECT * FROM moderation_logs WHERE target_id=$1 ORDER BY id DESC LIMIT 100',[req.params.id])]);res.json({messages:m.rows,links:l.rows,moderation:b.rows});}catch(e){next(e);}});
app.patch('/api/admin/users/:id',requireAuth,requireStaff('moderator'),async(req,res,next)=>{try{
 const {role,link_limit,ip_link_limit,ban,banHours,reason}=req.body||{};
 const target=(await pool.query('SELECT * FROM users WHERE id=$1',[req.params.id])).rows[0];if(!target)return res.status(404).json({error:'Üye bulunamadı.'});
 if(req.user.role!=='owner'&&target.role==='owner')return res.status(403).json({error:'Kurucu hesabı değiştirilemez.'});
 if(role!==undefined){if(req.user.role!=='owner'&&roles[role]>=roles[req.user.role])return res.status(403).json({error:'Kendi rolünüze eşit veya üst rol veremezsiniz.'});if(!(role in roles))return res.status(400).json({error:'Geçersiz rol.'});}
 if(link_limit!==undefined&&(!Number.isInteger(link_limit)||link_limit<0||link_limit>50))return res.status(400).json({error:'Hesap kotası 0-50 arasında olmalı.'});
 if(ip_link_limit!==undefined&&(!Number.isInteger(ip_link_limit)||ip_link_limit<0||ip_link_limit>50))return res.status(400).json({error:'IP kotası 0-50 arasında olmalı.'});
 const until=ban? (banHours?new Date(Date.now()+Math.min(Number(banHours),8760)*3600000):null):null;
 const r=await pool.query(`UPDATE users SET role=COALESCE($1,role),link_limit=COALESCE($2,link_limit),ip_link_limit=COALESCE($3,ip_link_limit),is_banned=COALESCE($4,is_banned),ban_until=CASE WHEN $4=TRUE THEN $5 WHEN $4=FALSE THEN NULL ELSE ban_until END,ban_reason=CASE WHEN $4=TRUE THEN $6 WHEN $4=FALSE THEN NULL ELSE ban_reason END WHERE id=$7 RETURNING id,username,role,link_limit,ip_link_limit,is_banned,ban_until,ban_reason`,
 [role??null,link_limit??null,ip_link_limit??null,ban===undefined?null:!!ban,until,reason||null,req.params.id]);
 await logAction(req.user,target.id,'user_update',{role,link_limit,ip_link_limit,ban,banHours,reason});res.json(r.rows[0]);
 }catch(e){next(e);}});
app.get('/api/admin/messages',requireAuth,requireStaff('admin'),async(req,res,next)=>{try{const q=String(req.query.q||'').slice(0,100);const r=await pool.query(`SELECT m.id,m.body,m.created_at,m.deleted_at,u.username,r.name room FROM messages m LEFT JOIN users u ON u.id=m.user_id LEFT JOIN rooms r ON r.id=m.room_id WHERE m.body ILIKE $1 ORDER BY m.id DESC LIMIT 300`,[`%${q}%`]);res.json(r.rows);}catch(e){next(e);}});
app.delete('/api/admin/messages/:id',requireAuth,requireStaff('moderator'),async(req,res,next)=>{try{await pool.query('UPDATE messages SET deleted_at=NOW(),deleted_by=$1 WHERE id=$2 AND deleted_at IS NULL',[req.user.id,req.params.id]);await logAction(req.user,null,'message_deleted',{messageId:req.params.id});io.emit('message:deleted',{id:Number(req.params.id)});res.json({ok:true});}catch(e){next(e);}});

io.on('connection',socket=>{
 const sess=socket.request.session;
 socket.on('room:join',async({roomId}={})=>{if(!roomId)return;socket.join(`room:${roomId}`);});
 socket.on('message:send',async({roomId,body}={})=>{try{
  if(!sess?.userId||typeof body!=='string'||!body.trim()||body.length>2000)return;
  const u=(await pool.query('SELECT * FROM users WHERE id=$1',[sess.userId])).rows[0];if(!u||u.is_banned|| (u.muted_until&&new Date(u.muted_until)>new Date()))return;
  const r=await pool.query('INSERT INTO messages(user_id,room_id,body) VALUES($1,$2,$3) RETURNING id,body,created_at',[u.id,roomId,body.trim()]);
  io.to(`room:${roomId}`).emit('message:new',{...r.rows[0],username:u.username,user_id:u.id});
 }catch(err){console.error('message error',err.message);}});
});
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:'Sunucu hatası. Lütfen daha sonra tekrar deneyin.'});});
const port=process.env.PORT||3000;server.listen(port,()=>console.log(`NEXORA listening on ${port}`));
