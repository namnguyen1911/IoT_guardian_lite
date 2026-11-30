const path=require('node:path');
process.env.PLAYWRIGHT_BROWSERS_PATH ||= path.resolve('outputs/ui_browser_check/browsers');
const {chromium} = require(path.resolve('outputs/ui_browser_check/node_modules/playwright'));
const assert=require('node:assert/strict');
const fs=require('node:fs');
(async()=>{
 const browser=await chromium.launch({headless:true});
 const context=await browser.newContext({viewport:{width:1440,height:1050},acceptDownloads:true});
 const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.route('**/*',route=>route.request().url().startsWith('http://127.0.0.1:8765/')?route.continue():route.abort());
 await page.goto('http://127.0.0.1:8765');await page.getByText('Frozen detector · R1–R8').waitFor();await page.getByText('1,696',{exact:true}).first().waitFor();
 await page.screenshot({path:'outputs/ui_browser_check/overview.png',fullPage:true});
 await page.locator('circle[data-minute]').first().focus();await page.keyboard.press('Enter');await page.locator('#detail-dialog[open]').waitFor();await page.getByRole('button',{name:'Close minute details'}).click();
 await page.locator('[data-alert="0"]').click();await page.getByText('Saved packet investigation',{exact:true}).waitFor();await page.getByRole('button',{name:'Close minute details'}).click();
 await page.getByRole('link',{name:'Evaluation',exact:true}).click();await page.getByText('96.53%',{exact:true}).waitFor();await page.getByRole('button',{name:'Inspect attack-labeled misses →'}).click();
 await page.locator('#status-filter').waitFor();assert.equal(await page.locator('tbody tr').count(),9);
 await page.locator('#status-filter').selectOption('benignflags');assert.equal(await page.locator('tbody tr').count(),2);
 const windowDownload=page.waitForEvent('download');await page.getByRole('button',{name:'Export CSV'}).click();const wd=await windowDownload;assert.match(fs.readFileSync(await wd.path(),'utf8').split('\n')[0],/packet_count/);
 await page.getByRole('link',{name:'Alerts',exact:false}).first().click();await page.locator('#rule-filter').selectOption('R7');assert.equal(await page.locator('tbody tr').count(),30);
 await page.getByRole('button',{name:'Next →',exact:true}).click();assert.equal(await page.locator('tbody tr').count(),2);
 const downloadPromise=page.waitForEvent('download');await page.getByRole('button',{name:'Export CSV'}).click();const download=await downloadPromise;assert.equal(download.suggestedFilename(),'guardian-alerts.csv');
 await page.getByRole('link',{name:'Analyze traffic',exact:true}).click();await page.getByRole('button',{name:'Browse',exact:true}).first().click();await page.locator('#browser-dialog[open]').waitFor();await page.getByRole('button',{name:'Close file browser'}).click();
 await page.getByRole('button',{name:'Use example inputs →'}).click();await page.getByRole('button',{name:'Run analysis',exact:true}).click();await page.getByText('Analysis complete. Open a flagged minute to inspect its evidence.').waitFor({timeout:30000});
 await page.getByRole('link',{name:'Evaluation',exact:true}).click();await page.getByText('96.53%',{exact:true}).waitFor();await page.screenshot({path:'outputs/ui_browser_check/fresh-evaluation.png',fullPage:true});
 await page.getByRole('link',{name:'Train baseline',exact:true}).click();await page.getByRole('button',{name:'Use example inputs →'}).click();await page.locator('[name="normal_confirmed"]').check();await page.getByRole('button',{name:'Train baseline',exact:true}).click();await page.getByText('Baseline saved. Analyze separate held-out traffic next.').waitFor({timeout:30000});await page.getByText('478',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Use this baseline →'}).click();assert.match(await page.locator('#baseline').inputValue(),/outputs\/ui\/runs\/.*\/baseline.json/);
 // A real invalid path should show an actionable error, not leave a permanent spinner.
 await page.locator('#input').fill('missing.csv');await page.getByRole('button',{name:'Run analysis',exact:true}).click();await page.getByText(/Choose an existing/).waitFor({timeout:10000});assert.equal(await page.locator('#progress').isVisible(),false);
 await page.setViewportSize({width:390,height:844});await page.goto('http://127.0.0.1:8765/#overview');await page.reload();await page.getByText('1,696',{exact:true}).first().waitFor();await page.screenshot({path:'outputs/ui_browser_check/mobile.png',fullPage:true});
 const overflow=await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth);assert.equal(overflow,false,'No horizontal page overflow on mobile');
 await page.getByRole('link',{name:'Getting started',exact:true}).click();await page.getByRole('heading',{name:'Your workflow',exact:true}).waitFor();
 assert.deepEqual(errors,[]);fs.writeFileSync('outputs/ui_browser_check/results.json',JSON.stringify({status:'passed',browser:'Chromium headless',consoleErrors:errors,checks:['recorded overview','keyboard chart marker','minute CSV includes feature counts','saved review dialog','label metrics','nine misses','two benign flags','rule filtering and pagination','CSV export','file browser','fresh analysis replay','baseline training','use new baseline','invalid-file recovery','mobile layout','guide'],screenshots:['overview.png','fresh-evaluation.png','mobile.png']},null,2));
 await browser.close();console.log('Browser checks passed.');
})().catch(e=>{console.error(e);process.exit(1);});

