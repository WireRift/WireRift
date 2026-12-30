package dashboard

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func dashboardBehavior(t *testing.T, mode int) []int {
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
		p := strings.Index(indexHTML, start)
		if p < 0 {
			t.Fatal("missing start", start)
		}
		q := strings.Index(indexHTML[p:], end)
		if q < 0 {
			t.Fatal("missing end", end)
		}
		return indexHTML[p : p+q]
	}
	js := `var control=0,actual=0,buttons=[],elements={},cleared=[];
function node(tag){var n={tag,style:{},children:[],classList:{add(){},remove(){},toggle(){}},attrs:{},appendChild(x){this.children.push(x)},getAttribute(k){return this.attrs[k]},setAttribute(k,v){this.attrs[k]=v},removeAttribute(k){delete this.attrs[k]},textContent:''};if(tag==='button')buttons.push(n);return n}
var document={createElement:node,createDocumentFragment(){return node('fragment')},createTextNode(s){var n=node('text');n.textContent=s;return n}};
function $(id){return elements[id]||(elements[id]=node(id))}function fmtTime(x){return String(x)}function fmtDuration(x){return String(x)}function highlightJson(x){return String(x)}function formatHeadersText(){return ''}function buildSection(){return node('section')}function replayReq(){}
var SLOW_NS=500e6,inspClass='',selected=[];function exportCurl(i){selected.push(requestsCache[i].id)}
var requestsCache=[{id:'first',method:'GET',path:'/first',duration_ms:1,status_code:200},{id:'second',method:'GET',path:'/match',duration_ms:1e9,status_code:500}];
function clickExport(){var b=buttons.find(function(x){return x.textContent==='cURL'});if(!b)throw Error('button missing');b.onclick({stopPropagation(){}})}
var apiToken='fixture',statsInterval=1,reqInterval=2,adminInterval=3,cnTimer=4,uptimeTimer=5,animFrame=6;var sessionStorage={removeItem(){}};function clearInterval(x){cleared.push(x)}function cancelAnimationFrame(){}function showLogin(){}
`
	js += section("function fmtBytes(", "function fmtTime(") + section("function renderRequests()", "function buildSection(") + section("function logout()", "var loginByToken")
	js += fmt.Sprintf(`var mode=%d;
if(mode===94){control=fmtBytes(1024)==='1.0 KB'?1:0;actual=fmtBytes(0.5)==='0.5 B'?1:0;}
if(mode===95||mode===195||mode===295){$('searchInspector').value='';renderRequests();clickExport();control=selected[0]==='first'?1:0;buttons=[];selected=[];if(mode===95)$('searchInspector').value='match';if(mode===195)inspClass='5';if(mode===295)inspClass='slow';renderRequests();clickExport();actual=selected[0]==='second'?1:0;}
if(mode===96){logout();control=cleared.includes(1)&&cleared.includes(2)?1:0;actual=cleared.includes(3)&&cleared.includes(4)&&adminInterval===null&&cnTimer===null?1:0;}
if(mode===194){control=1;actual=fmtBytes(0)==='0 B'&&fmtBytes(1)==='1.0 B'?1:0;}
if(mode===294){control=1;actual=fmtBytes(0.1)==='0.1 B'&&fmtBytes(1048576)==='1.0 MB'?1:0;}
if(mode===196){adminInterval=null;cnTimer=null;logout();control=1;actual=apiToken===''&&statsInterval===null&&reqInterval===null?1:0;}
if(mode===296){logout();logout();control=1;actual=cleared.filter(x=>x===3).length===1&&cleared.filter(x=>x===4).length===1?1:0;}
console.log(JSON.stringify([control,actual]));`, mode)
	out, err := exec.Command(jsRuntime, "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("dashboard JS fixture: %v: %s", err, out)
	}
	var a []int
	if err := json.Unmarshal(out, &a); err != nil || len(a) != 2 {
		t.Fatalf("dashboard result: %v: %s", err, out)
	}
	return a
}

func TestDashboardFractionalBytes(t *testing.T) {
	if a := dashboardBehavior(t, 94); a[0] != 1 || a[1] != 1 {
		t.Fatalf("fractional byte rate: %v", a)
	}
}
func TestInspectorFilteredExport(t *testing.T) {
	if a := dashboardBehavior(t, 95); a[0] != 1 || a[1] != 1 {
		t.Fatalf("filtered row exported a different request: %v", a)
	}
}
func TestLogoutStopsBackgroundTimers(t *testing.T) {
	if a := dashboardBehavior(t, 96); a[0] != 1 || a[1] != 1 {
		t.Fatalf("background timers survived logout: %v", a)
	}
}
