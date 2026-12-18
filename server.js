const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");
const path = require("path");
const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
app.use(express.json());
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: "auto", maxAge: 7*86400000 } }));
app.use(express.static(path.join(__dirname, "public")));
const auth=(req,res,next)=>req.session.user?next():res.status(401).json({error:"Войдите в аккаунт"});
const admin=(req,res,next)=>req.session.user?.role==="admin"?next():res.status(403).json({error:"Только администратор"});
async function init(){
 await pool.query(`CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'student');
 CREATE TABLE IF NOT EXISTS questions(id SERIAL PRIMARY KEY,section TEXT NOT NULL,prompt TEXT NOT NULL,options JSONB NOT NULL,answer INT NOT NULL,explanation TEXT DEFAULT '');
 CREATE TABLE IF NOT EXISTS attempts(id SERIAL PRIMARY KEY,user_id INT REFERENCES users(id) ON DELETE CASCADE,score INT NOT NULL,total INT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW());`);
 if(process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD){
  const email=process.env.ADMIN_EMAIL.toLowerCase();
  const found=await pool.query("SELECT id FROM users WHERE email=$1",[email]);
  if(!found.rowCount) await pool.query("INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,'admin')",
   ["Владелец",email,await bcrypt.hash(process.env.ADMIN_PASSWORD,12)]);
 }
}
const publicUser=u=>({id:u.id,name:u.name,email:u.email,role:u.role});
app.post("/api/register",async(req,res)=>{try{
 const {name,email,password}=req.body;
 if(!name?.trim()||!/^.+@.+\..+$/.test(email||"")||(password||"").length<8)return res.status(400).json({error:"Укажите имя, почту и пароль от 8 символов"});
 const r=await pool.query("INSERT INTO users(name,email,password_hash) VALUES($1,$2,$3) RETURNING *",[name.trim(),email.toLowerCase(),await bcrypt.hash(password,12)]);
 req.session.user=publicUser(r.rows[0]);res.json({user:req.session.user});
 }catch(e){res.status(400).json({error:e.code==="23505"?"Эта почта уже зарегистрирована":"Ошибка регистрации"});}});
app.post("/api/login",async(req,res)=>{const r=await pool.query("SELECT * FROM users WHERE email=$1",[String(req.body.email||"").toLowerCase()]);
 if(!r.rowCount||!await bcrypt.compare(req.body.password||"",r.rows[0].password_hash))return res.status(401).json({error:"Неверная почта или пароль"});
 req.session.user=publicUser(r.rows[0]);res.json({user:req.session.user});});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",(req,res)=>res.json({user:req.session.user||null}));
app.get("/api/questions",async(req,res)=>res.json((await pool.query("SELECT id,section,prompt,options,explanation FROM questions ORDER BY id")).rows));
app.post("/api/attempts",auth,async(req,res)=>{const {score,total}=req.body;if(!Number.isInteger(score)||!Number.isInteger(total)||total<1||score<0||score>total)return res.status(400).json({error:"Некорректный результат"});
 res.json((await pool.query("INSERT INTO attempts(user_id,score,total) VALUES($1,$2,$3) RETURNING *",[req.session.user.id,score,total])).rows[0]);});
app.get("/api/attempts",auth,async(req,res)=>res.json((await pool.query("SELECT * FROM attempts WHERE user_id=$1 ORDER BY created_at DESC",[req.session.user.id])).rows));
app.get("/api/admin/users",auth,admin,async(req,res)=>res.json((await pool.query("SELECT id,name,email,role FROM users ORDER BY id DESC")).rows));
app.get("/api/admin/attempts",auth,admin,async(req,res)=>res.json((await pool.query("SELECT a.*,u.name,u.email FROM attempts a JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC")).rows));
app.post("/api/admin/questions",auth,admin,async(req,res)=>{const {section,prompt,options,answer,explanation=""}=req.body;
 if(!section||!prompt||!Array.isArray(options)||options.length<2||!Number.isInteger(answer)||answer<0||answer>=options.length)return res.status(400).json({error:"Проверьте поля вопроса"});
 res.json((await pool.query("INSERT INTO questions(section,prompt,options,answer,explanation) VALUES($1,$2,$3,$4,$5) RETURNING *",[section,prompt,JSON.stringify(options),answer,explanation])).rows[0]);});
app.delete("/api/admin/questions/:id",auth,admin,async(req,res)=>{await pool.query("DELETE FROM questions WHERE id=$1",[req.params.id]);res.json({ok:true});});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log("ORT listening on "+port))).catch(e=>{console.error(e);process.exit(1)});
