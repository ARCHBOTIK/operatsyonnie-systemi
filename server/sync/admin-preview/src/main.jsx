import React,{useEffect,useRef,useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';

const mib = n => new Intl.NumberFormat('ru', {maximumFractionDigits:1}).format(n / 1048576) + ' МиБ';
const state = {active:'Активно',revoked:'Отозвано'};
const PLATFORM = {android:'Android',windows:'Windows'};
const BACKUP = {verified:'Проверена',missing:'Не проверена'};
const HEALTH = {available:'Доступен',degraded:'Нестабильно'};
const TASK = {ok:'Без ошибок',warning:'Требует внимания'};

function App(){
 const token=useRef(''), request=useRef(null), dialog=useRef(null);
 const [input,setInput]=useState(''), [view,setView]=useState(null), [busy,setBusy]=useState(false);
 const [message,setMessage]=useState(''), [error,setError]=useState(false), [selection,setSelection]=useState(null);
 const logout=()=>{
   request.current?.abort(); request.current=null; token.current='';
   setInput('');setSelection(null);setView(null);setBusy(false);setMessage('');setError(false);
 };
 useEffect(()=>{
   window.addEventListener('pagehide',logout);
   return ()=>{window.removeEventListener('pagehide',logout);request.current?.abort();token.current='';};
 },[]);
 useEffect(()=>{
   if(selection && dialog.current && !dialog.current.open) dialog.current.showModal();
 },[selection]);
 async function load(page=1,revoke=null){
   if(request.current || !token.current) return;
   const ctl = new AbortController();
   request.current=ctl;
   const timer=setTimeout(()=>ctl.abort(),8000);
   setBusy(true);setMessage('');setError(false);
   const send=(path,method='GET')=>fetch('/ops-preview/'+path,{method,signal:ctl.signal,cache:'no-store',
     credentials:'omit',redirect:'error',headers:{Authorization:'Bearer '+token.current}});
   try{
     if(revoke){
       const result=await send('devices/'+encodeURIComponent(revoke.id),'DELETE');
       if(result.status===401){logout();setError(true);setMessage('Сессия истекла. Войдите заново.');return;}
       if(!result.ok) throw new Error('request');
       if(request.current!==ctl) return;
       setSelection(null);
     }
     const response=await send('dashboard?page='+page);
     if(request.current!==ctl) return;
     if(response.status===401){logout();setError(true);setMessage('Токен не принят или сессия истекла.');return;}
     if(!response.ok) throw new Error('request');
     const data=await response.json();
     if(request.current!==ctl) return;
     setView(data);
     if(revoke) setMessage('Доступ устройства отозван.');
   }catch{
     if(request.current===ctl){if(revoke)setSelection(null);setError(true);setMessage('Запрос не выполнен. Обновите список перед повтором.');}
   }finally{
     clearTimeout(timer);
     if(request.current===ctl){request.current=null;setBusy(false);}
   }
 }
 function submit(event){
   event.preventDefault();
   token.current=input.trim();setInput('');
   void load();
 }
 return <main className="shell">
  <header className="head"><div className="brand"><div className="mark" aria-hidden="true">SP</div><div><strong>Secure Password</strong><small>Панель оператора</small></div></div>
   {view && <button className="secondary" onClick={logout}>Выйти</button>}
  </header>
  <section className="hero"><span className="pill">Локальный прототип</span><h1>Синхронизация</h1>
   <p>Проверяйте состояние сервера и управляйте доступом устройств. Содержимое хранилищ здесь недоступно.</p>
  </section>
  {message && <p className={error?'callout error':'callout'} role={error?'alert':'status'}>{message}</p>}
  {!view?<form className="panel login" onSubmit={submit} autoComplete="off">
    <h2>Вход в консоль</h2><label htmlFor="access">Токен администратора</label>
    <input id="access" type="password" autoComplete="off" maxLength={128} required value={input} onChange={e=>setInput(e.target.value)}/>
    <button disabled={busy}>{busy?'Проверка…':'Войти'}</button>
    <small>Токен не записывается в хранилище браузера.</small>
  </form>:<>
    <section className="metrics" aria-label="Состояние сервиса">
      <article className="panel metric"><small>Сервер</small><strong>{HEALTH[view.summary.health]}</strong><span>Протокол {view.summary.protocol}</span></article>
      <article className="panel metric"><small>Квота</small><strong>{mib(view.summary.used)}</strong><span>из {mib(view.summary.quota)}</span></article>
      <article className="panel metric"><small>Фоновые задачи</small><strong>{TASK[view.summary.jobs]}</strong><span>В очереди: {view.summary.queued}</span></article>
      <article className="panel metric"><small>Резервная копия</small><strong>{BACKUP[view.summary.backup]}</strong><span>{view.summary.backup==='missing'?'Нужна проверка восстановления':'Проверка восстановления пройдена'}</span></article>
    </section>
    <section className="panel devices" aria-labelledby="devices" aria-busy={busy}>
      <div className="toolbar"><div><h2 id="devices">Устройства</h2><small>{view.role==='manager'?'Можно отозвать доступ':'Режим просмотра'}</small></div>
       <button className="secondary" onClick={()=>void load(view.page)} disabled={busy}>Обновить</button>
      </div>
      <ul className="rows" aria-label="Зарегистрированные устройства">
        {view.items.map(d=><li key={d.id}>
          <div><strong>{PLATFORM[d.platform]}</strong><small>Устройство {d.id}</small></div>
          <span className={'chip '+d.status}>{state[d.status]}</span>
          {view.role==='manager'&&d.status==='active'&&
            <button className="secondary action" disabled={busy} onClick={()=>setSelection(d)} aria-label={'Отозвать доступ '+d.id}>Отозвать</button>}
        </li>)}
      </ul>
      <nav className="pages" aria-label="Страницы устройств">
        <button className="secondary" disabled={busy||view.page<=1} onClick={()=>void load(view.page-1)}>Назад</button>
        <span aria-live="polite">Страница {view.page} из {view.pages}</span>
        <button className="secondary" disabled={busy||view.page>=view.pages} onClick={()=>void load(view.page+1)}>Далее</button>
      </nav>
    </section>
  </>}
  {selection&&<dialog ref={dialog} onCancel={()=>setSelection(null)} aria-labelledby="confirm-label">
    <form method="dialog" onSubmit={e=>{e.preventDefault();setSelection(null);}}><h2 id="confirm-label">Отозвать доступ?</h2>
      <p>Устройство {selection.id} не сможет продолжить синхронизацию.</p>
      <div className="dialog-buttons"><button className="secondary" autoFocus>Отмена</button>
       <button className="danger" type="button" disabled={busy} onClick={()=>void load(view.page,selection)}>Подтвердить отзыв</button></div>
    </form>
  </dialog>}
 </main>;
}
createRoot(document.getElementById('root')).render(<App/>);
