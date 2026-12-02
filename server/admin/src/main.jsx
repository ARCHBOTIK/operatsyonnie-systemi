import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

const formatBytes = n => new Intl.NumberFormat('ru', { maximumFractionDigits: 2 }).format(n / 1048576) + ' МиБ';
const formatTime = n => new Intl.DateTimeFormat('ru', { dateStyle: 'short', timeStyle: 'medium' }).format(n);

const iconPaths = {
  shield: 'M12 22c5-2 8-5.8 8-10V5l-8-3-8 3v7c0 4.2 3 8 8 10Zm-3-10 2 2 4-4',
  lock: 'M7 10V7a5 5 0 0 1 10 0v3M5 10h14v11H5zM12 15v2',
  relay: 'M3 8h17m-4-4 4 4-4 4M21 16H4m4-4-4 4 4 4',
  database: 'M20 6c0 2.2-3.6 4-8 4S4 8.2 4 6s3.6-4 8-4 8 1.8 8 4ZM4 6v12c0 2.2 3.6 4 8 4s8-1.8 8-4V6M4 12c0 2.2 3.6 4 8 4s8-1.8 8-4',
  time: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0Zm-10-6v6l4 2',
  refresh: 'M19 11a7 7 0 1 0-1.5 5M19 5v6h-6',
  exit: 'M10 17v4H3V3h7v4m3 1 4 4-4 4m4-4H8',
};
function Icon({ name }) {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6"
    strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={iconPaths[name]}/></svg>;
}

function App() {
  const credential = useRef('');
  const pending = useRef(null);
  const mounted = useRef(null);
  const [snapshot, setSnapshot] = useState(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const [revokeId, setRevokeId] = useState(null);
  const [authInput, setAuthInput] = useState('');
  const shouldLock = () => {
    pending.current?.abort();
    pending.current = null;
    credential.current = '';
    setAuthInput('');
    setSnapshot(null);
    setRevokeId(null);
    setBusy(false);
    setNotice('');
  };
  useEffect(() => {
    const onPageHide = () => shouldLock();
    window.addEventListener('pagehide', onPageHide);
    mounted.current = true;
    return () => {
      mounted.current = false;
      window.removeEventListener('pagehide', onPageHide);
      pending.current?.abort();
      credential.current = '';
    };
  }, []);

  const run = async (revoke = null) => {
    if (pending.current) return;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort('deadline'), 12_000);
    pending.current = controller;
    setBusy(true);
    setNotice('');
    const request = (path, method, signal) => fetch('/api/v1/admin/' + path, {
      method, signal, cache: 'no-store', credentials: 'omit', redirect: 'error',
      headers: { Authorization: 'Bearer ' + credential.current },
    });
    try {
      if (revoke) {
        const response = await request('transfers/' + revoke, 'DELETE', controller.signal);
        if (response.status === 401) throw new Error('unauthorized');
        if (!response.ok && response.status !== 404) throw new Error('request');
      }
      const result = await request('status', 'GET', controller.signal);
      if (result.status === 401) throw new Error('unauthorized');
      if (!result.ok) throw new Error('request');
      const data = await result.json();
      if (pending.current !== controller || !mounted.current) return;
      setSnapshot(data);
      setRevokeId(null);
      if (revoke) setNotice('Передача больше недоступна на сервере.');
    } catch (error) {
      if (pending.current !== controller || !mounted.current) return;
      if (error.message === 'unauthorized') {
        credential.current = '';
        setSnapshot(null);
        setRevokeId(null);
        setNotice('Токен не принят. Проверьте конфигурацию сервера.');
      } else {
        setNotice('Запрос не прошёл. Обновите список перед повтором.');
      }
    } finally {
      clearTimeout(timeout);
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  };

  const login = event => {
    event.preventDefault();
    if (!/^[a-f0-9]{64}$/.test(authInput.trim())) {
      setNotice('Введите токен в виде 64 шестнадцатеричных символов.');
      return;
    }
    credential.current = authInput.trim();
    setAuthInput('');
    void run();
  };

  return <main className="shell">
    <header className="page-header">
      <div className="brand">
        <span className="brand-mark"><Icon name="shield"/></span>
        <div><p className="brand-name">Secure Password</p><p className="brand-caption">Консоль администратора</p></div>
      </div>
      {snapshot && <button className="secondary icon-button" onClick={shouldLock}><Icon name="exit"/>Выйти</button>}
    </header>

    <div className="hero">
      <div className="hero-content">
        <p className="eyebrow"><span aria-hidden="true"/> ЗАЩИЩЁННАЯ ПЕРЕДАЧА</p>
        <h1>Ретранслятор</h1>
        <p>Управление временными зашифрованными передачами. Пароли, ключи и содержимое хранилищ недоступны в панели.</p>
      </div>
      <div className="hero-art" aria-hidden="true"><div className="hero-lock"><Icon name="shield"/></div></div>
    </div>

    {notice && <p className={snapshot ? 'notice' : 'notice notice-error'} role="status">{notice}</p>}
    {!snapshot ? <form className="panel sign-in" onSubmit={login} autoComplete="off">
      <span className="metric-icon"><Icon name="lock"/></span>
      <div><h2>Вход администратора</h2><p className="hint">Используйте токен, настроенный на сервере.</p></div>
      <label htmlFor="admin-token">Токен ретранслятора</label>
      <input id="admin-token" type="password" autoComplete="off" autoCapitalize="none" spellCheck="false" maxLength="70"
        placeholder="64 шестнадцатеричных символа" value={authInput}
        onChange={event => setAuthInput(event.target.value)} required disabled={busy}/>
      <button disabled={busy} type="submit">{busy ? 'Вход…' : 'Войти в консоль'}</button>
      <p className="sign-in-note"><Icon name="shield"/>Токен не сохраняется в браузере.</p>
    </form> : <>
      <section className="metrics" aria-label="Состояние сервера">
        <article className="panel metric"><span className="metric-icon"><Icon name="relay"/></span><p>Активных передач</p><strong>{snapshot.active}</strong><small>Ожидают получения</small></article>
        <article className="panel metric"><span className="metric-icon"><Icon name="database"/></span><p>Занято из лимита</p><strong>{formatBytes(snapshot.encryptedBytes)}</strong><small>из {formatBytes(snapshot.maxTotalBytes)}</small></article>
        <article className="panel metric"><span className="metric-icon"><Icon name="time"/></span><p>Срок передачи</p><strong>{snapshot.ttlSeconds / 60} мин</strong><small>до {formatBytes(snapshot.maxEnvelopeBytes)} на передачу</small></article>
      </section>
      <section className="panel transfers" aria-labelledby="transfers-title">
        <div className="row-head">
          <div><h2 id="transfers-title">Активные передачи</h2><p className="hint">Отзыв удаляет серверную копию. Уже скачанные данные останутся у получателя.</p></div>
          <button className="secondary icon-button" disabled={busy} onClick={() => void run()}><Icon name="refresh"/>{busy ? 'Запрос…' : 'Обновить'}</button>
        </div>
        {snapshot.transfers.length === 0 ? <div className="empty"><span className="metric-icon"><Icon name="relay"/></span><strong>Сейчас передач нет</strong><span>Новые передачи появятся после обновления списка.</span></div> :
          <div className="table-scroll"><table role="table"><thead role="rowgroup"><tr role="row"><th scope="col">Идентификатор</th><th scope="col">Создана</th><th scope="col">Истекает</th><th scope="col">Размер</th><th scope="col">Действие</th></tr></thead>
          <tbody role="rowgroup">{snapshot.transfers.map(t => <tr key={t.id} role="row">
            <td role="cell"><span className="mobile-label" aria-hidden="true">Идентификатор</span><code>{t.id}</code></td>
            <td role="cell"><span className="mobile-label" aria-hidden="true">Создана</span><time dateTime={new Date(t.createdAt).toISOString()}>{formatTime(t.createdAt)}</time></td>
            <td role="cell"><span className="mobile-label" aria-hidden="true">Истекает</span><time dateTime={new Date(t.expiresAt).toISOString()}>{formatTime(t.expiresAt)}</time></td>
            <td role="cell"><span className="mobile-label" aria-hidden="true">Размер</span>{formatBytes(t.bytes)}</td>
            <td role="cell">{revokeId === t.id ? <div className="inline-buttons">
              <button className="danger" disabled={busy} aria-label={'Подтвердить отзыв передачи ' + t.id} onClick={() => void run(t.id)}>Подтвердить</button>
              <button className="secondary" disabled={busy} onClick={() => setRevokeId(null)}>Отмена</button>
            </div> : <button className="secondary" disabled={busy} aria-label={'Отозвать передачу ' + t.id} onClick={() => setRevokeId(t.id)}>Отозвать</button>}</td>
          </tr>)}</tbody></table></div>}
      </section>
    </>}
    <footer><span>Secure Password</span><span>Содержимое передач зашифровано</span></footer>
  </main>;
}

createRoot(document.getElementById('root')).render(<App/>);
