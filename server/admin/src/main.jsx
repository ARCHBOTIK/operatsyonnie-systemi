import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

const formatBytes = n => new Intl.NumberFormat('ru', { maximumFractionDigits: 2 }).format(n / 1048576) + ' МиБ';
const formatTime = n => new Intl.DateTimeFormat('ru', { dateStyle: 'short', timeStyle: 'medium' }).format(n);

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
      <div className="brand"><div className="logo" aria-hidden="true">SP</div><div><p className="eyebrow">SECURE PASSWORD</p><h1>Ретранслятор</h1></div></div>
      {snapshot && <button className="secondary" onClick={shouldLock}>Выйти</button>}
    </header>
    <p className="subtitle">Управление временными зашифрованными передачами. Хранилища и ключи недоступны в панели.</p>
    {notice && <p className="notice" role="status">{notice}</p>}
    {!snapshot ? <form className="panel sign-in" onSubmit={login} autoComplete="off">
      <h2>Вход администратора</h2>
      <label htmlFor="admin-token">Токен ретранслятора</label>
      <input id="admin-token" type="password" autoComplete="off" autoCapitalize="none" spellCheck="false" maxLength="70"
        value={authInput} onChange={event => setAuthInput(event.target.value)} required disabled={busy}/>
      <button disabled={busy} type="submit">{busy ? 'Вход…' : 'Войти'}</button>
    </form> : <>
      <section className="metrics" aria-label="Состояние сервера">
        <article className="panel"><p>Активных передач</p><strong>{snapshot.active}</strong></article>
        <article className="panel"><p>Занято из лимита</p><strong>{formatBytes(snapshot.encryptedBytes)}</strong><small>из {formatBytes(snapshot.maxTotalBytes)}</small></article>
        <article className="panel"><p>Срок передачи</p><strong>{snapshot.ttlSeconds / 60} мин</strong><small>до {formatBytes(snapshot.maxEnvelopeBytes)} на передачу</small></article>
      </section>
      <section className="panel transfers">
        <div className="row-head"><h2>Активные передачи</h2><button className="secondary" disabled={busy} onClick={() => void run()}>{busy ? 'Запрос…' : 'Обновить'}</button></div>
        <p className="hint">Отзыв удаляет данные с сервера. Уже скачанную копию отозвать нельзя.</p>
        {snapshot.transfers.length === 0 ? <p className="empty">Сейчас передач нет.</p> :
          <div className="table-scroll"><table><thead><tr><th>Идентификатор</th><th>Создана</th><th>Истекает</th><th>Размер</th><th>Действие</th></tr></thead>
          <tbody>{snapshot.transfers.map(t => <tr key={t.id}>
            <td><code>{t.id}</code></td><td>{formatTime(t.createdAt)}</td><td>{formatTime(t.expiresAt)}</td><td>{formatBytes(t.bytes)}</td>
            <td>{revokeId === t.id ? <div className="inline-buttons">
              <button className="danger" disabled={busy} aria-label={'Подтвердить отзыв передачи ' + t.id} onClick={() => void run(t.id)}>Подтвердить</button>
              <button className="secondary" disabled={busy} onClick={() => setRevokeId(null)}>Отмена</button>
            </div> : <button className="secondary" disabled={busy} aria-label={'Отозвать передачу ' + t.id} onClick={() => setRevokeId(t.id)}>Отозвать</button>}</td>
          </tr>)}</tbody></table></div>}
      </section>
    </>}
  </main>;
}

createRoot(document.getElementById('root')).render(<App/>);
