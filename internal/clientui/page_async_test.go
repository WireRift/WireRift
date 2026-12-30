package clientui

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// pageAsyncResult runs the served callbacks with explicitly released promises.
// Result[0] is the normal-order control, result[1] the forced stale completion.
func pageAsyncResult(t *testing.T, mode int) []int {
	t.Helper()
	jsRuntime := ""
	for _, name := range []string{"node", "bun"} {
		if path, err := exec.LookPath(name); err == nil {
			jsRuntime = path
			break
		}
	}
	if jsRuntime == "" {
		t.Skip("JavaScript behavior check requires Node.js or Bun")
	}
	section := func(start, end string) string {
		a := strings.Index(pageHTML, start)
		if a < 0 {
			t.Fatal("missing start", start)
		}
		b := strings.Index(pageHTML[a:], end)
		if b < 0 {
			t.Fatal("missing end", end)
		}
		return pageHTML[a : a+b]
	}
	js := `var elements={};function $(id){return elements[id]||(elements[id]={checked:false,innerHTML:'',textContent:'',classList:{add(){},remove(){}},scrollIntoView(){}})}
function esc(s){return String(s)}function sc(){return ''}function fb(s){return String(s)}function kv(){return ''}function body(){return ''}function replay(){}
var rows=[],lastId=0,selected=0,trafficPending=false,trafficGeneration=0,trafficRequests=[],details={},deletes=[];
function renderState(){}function renderTraffic(){}
function api(m,p){return new Promise(function(resolve,reject){if(p==='/api/state'){resolve({});return}if(m==='DELETE'){deletes.push({resolve,reject});return}if(p.indexOf('?since=')>=0){trafficRequests.push({resolve,reject});return}details[p.split('/').pop()]={resolve,reject}})}
function detail(id){return {id,kind:'http',method:'GET',path:'/request-'+id,time:'2026-01-01',ms:0,bytes_in:0,bytes_out:0,tunnel:'demo',local:'app',request:{},response:{}}}
function releaseDetail(id){details[id].resolve(detail(id))}
async function tick(){await new Promise(setImmediate)}
`
	js += section("function poll()", "$('connectBtn')") + section("$('clearBtn').onclick=", "$('tbTraffic').onclick=") + section("var cur=null", "function q1")
	js += fmt.Sprintf(`
(async function(){var control,actual;
 if(%d===80){selected=1;showDetail(1);releaseDetail(1);await tick();control=cur.id===1?1:0;selected=2;showDetail(2);selected=3;showDetail(3);releaseDetail(3);await tick();releaseDetail(2);await tick();actual=cur.id===3?1:0;}
 if(%d===81){poll();trafficRequests[0].resolve({rows:[{id:1}],last:1});await tick();control=rows.length===1?1:0;rows=[];lastId=0;trafficRequests=[];poll();poll();var pending=trafficRequests.slice();pending[0].resolve({rows:[{id:1}],last:1});await tick();if(pending[1]){pending[1].resolve({rows:[{id:1}],last:1});await tick()}actual=rows.length===1?1:0;}
 if(%d===82){poll();var stale=trafficRequests[0];$('clearBtn').onclick();deletes[0].resolve({});await tick();control=rows.length===0?1:0;stale.resolve({rows:[{id:1}],last:1});await tick();actual=rows.length===0?1:0;}

 var mode=%d;
 if(mode===180){selected=2;showDetail(2);selected=3;showDetail(3);releaseDetail(2);await tick();releaseDetail(3);await tick();control=1;actual=cur.id===3?1:0;}
 if(mode===280){selected=2;showDetail(2);selected=3;showDetail(3);releaseDetail(3);await tick();details[2].reject(new Error('old'));await tick();control=1;actual=cur.id===3&&$('detail').innerHTML.indexOf('old')<0?1:0;}
 if(mode===181){poll();trafficRequests[0].reject(new Error('retry'));await tick();poll();trafficRequests[1].resolve({rows:[{id:2}],last:2});await tick();control=1;actual=rows.length===1&&lastId===2?1:0;}
 if(mode===281){$('pause').checked=true;poll();control=trafficRequests.length===0?1:0;$('pause').checked=false;poll();trafficRequests[0].resolve({rows:[{id:1}],last:1});await tick();actual=rows.length===1?1:0;}
 if(mode===182||mode===282){if(mode===282){poll();trafficRequests[0].resolve({rows:[{id:1}],last:1});await tick()}else{rows=[{id:1}]}control=rows.length===1?1:0;$('clearBtn').onclick();deletes[0].resolve({});await tick();actual=rows.length===0&&lastId===0?1:0;}
 console.log(JSON.stringify([control,actual]));
})().catch(function(e){console.error(e);process.exit(2)});`, mode, mode, mode, mode)
	out, err := exec.Command(jsRuntime, "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("page harness: %v: %s", err, out)
	}
	var a []int
	if err := json.Unmarshal(out, &a); err != nil || len(a) != 2 {
		t.Fatalf("page result: %v: %s", err, out)
	}
	return a
}

func TestUIDetailSelection(t *testing.T) {
	if a := pageAsyncResult(t, 80); a[0] != 1 || a[1] != 1 {
		t.Fatalf("latest selection lost: %v", a)
	}
}
func TestUITrafficPollOverlap(t *testing.T) {
	if a := pageAsyncResult(t, 81); a[0] != 1 || a[1] != 1 {
		t.Fatalf("duplicate rows after overlapping poll: %v", a)
	}
}
func TestUITrafficClearPending(t *testing.T) {
	if a := pageAsyncResult(t, 82); a[0] != 1 || a[1] != 1 {
		t.Fatalf("cleared rows resurrected: %v", a)
	}
}
