const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const html=fs.readFileSync(__dirname+'/index.html','utf8');
const source=html.split('<script>')[1].split('function save(){')[0];
function report(saved){
 return vm.runInNewContext(source+'\nactionList()', {localStorage:{getItem:()=>saved}});
}
test('initial handoff lists all four unresolved items in priority order',()=>{
 const t=report(null);
 assert.match(t,/4 unresolved   \/   2 high priority/);
 assert.deepEqual(t.match(/R-\d+/g),['R-01','R-02','R-03','R-04']);
 assert.equal(t,fs.readFileSync(__dirname+'/example.txt','utf8'));
});
test('verified records leave the action list',()=>{
 assert.match(report('{"R-01":2}'),/3 unresolved   \/   1 high priority/);
 assert.match(report('{"R-01":2,"R-02":2,"R-03":2,"R-04":2}'),/All five/);
});
test('invalid saved data cannot add to or corrupt the handoff',()=>{
 for(const bad of ['broken','[]','{"R-01":"constructor","R-02":-3,"other":"secret"}'])assert.equal(report(bad),report(null));
});
