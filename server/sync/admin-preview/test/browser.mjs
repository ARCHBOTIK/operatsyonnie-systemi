import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import {mkdir} from 'node:fs/promises';
import {join} from 'node:path';
import {makeFixture} from './fixture.mjs';

const {chromium}=await import(pathToFileURL(process.env.PLAYWRIGHT_MODULE));
const app=await makeFixture(new URL('../dist/',import.meta.url));
const bundle=process.env.CHROMIUM_BUNDLE_MODULE
  ? (await import(pathToFileURL(process.env.CHROMIUM_BUNDLE_MODULE))).default : null;
const browser=await chromium.launch({
  executablePath:process.env.CHROMIUM_BIN || (bundle ? await bundle.executablePath() : '/usr/bin/chromium'),
  args:bundle ? bundle.args : [], chromiumSandbox:false
});
const errors=[];
const output=process.env.SCREEN_DIR;
if(output)await mkdir(output,{recursive:true});
try{
 const page=await browser.newPage({viewport:{width:1440,height:950}});
 page.on('pageerror',error=>errors.push(String(error)));
 await page.goto(app.origin);
 await page.getByLabel('Токен администратора').fill('bad input');
 await page.getByRole('button',{name:'Войти',exact:true}).click();
 await page.getByRole('alert').getByText(/Токен не принят/).waitFor();
 await page.getByLabel('Токен администратора').fill(app.manager);
 await page.getByLabel('Токен администратора').press('Enter');
 await page.getByText('LAB-001',{exact:false}).waitFor();
 if(output)await page.screenshot({path:join(output,'securepassword-admin-desktop.png'),fullPage:true});
 assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
 await page.getByRole('button',{name:'Далее',exact:true}).focus();
 await page.keyboard.press('Enter');
 await page.getByText('Страница 2 из 2').waitFor();
 await page.getByRole('button',{name:'Отозвать доступ LAB-005'}).focus();
 await page.keyboard.press('Enter');
 await page.getByRole('dialog').waitFor();
 await page.keyboard.press('Escape');
 await page.getByRole('dialog').waitFor({state:'hidden'});
 await page.getByRole('button',{name:'Отозвать доступ LAB-005'}).click();
 await page.getByRole('button',{name:'Подтвердить отзыв'}).click();
 await page.getByRole('status').getByText('Доступ устройства отозван.').waitFor();
 assert.equal(await page.getByRole('button',{name:'Отозвать доступ LAB-005'}).count(),0);
 app.setBroken(true);
 await page.getByRole('button',{name:'Обновить'}).click();
 await page.getByRole('alert').getByText('Запрос не выполнен.',{exact:false}).waitFor();
 app.setBroken(false);
 await page.getByRole('button',{name:'Выйти'}).click();
 await page.getByRole('heading',{name:'Вход в консоль'}).waitFor();
 console.log('PASS bad login, manager login, keyboard pagination and confirm/cancel, errors, logout, no credential storage');

 const mobile=await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,deviceScaleFactor:1});
 mobile.on('pageerror',error=>errors.push(String(error)));
 await mobile.goto(app.origin);
 await mobile.getByLabel('Токен администратора').fill(app.reader);
 await mobile.getByRole('button',{name:'Войти',exact:true}).click();
 await mobile.getByText('Режим просмотра').waitFor();
 assert.equal(await mobile.getByRole('button',{name:/Отозвать доступ/}).count(),0);
 const forbidden=await fetch(app.origin+'/ops-preview/devices/LAB-001',{method:'DELETE',headers:{Authorization:'Bearer '+app.reader}});
 assert.equal(forbidden.status,403);
 assert.ok(await mobile.evaluate(()=>document.documentElement.scrollWidth <= window.innerWidth));
 if(output)await mobile.screenshot({path:join(output,'securepassword-admin-phone.png'),fullPage:true});
 assert.deepEqual(errors,[]);
 console.log('PASS read-only role enforced by browser UI and fixture API, mobile layout has no horizontal scroll');
} finally { await browser.close(); await app.close(); }
