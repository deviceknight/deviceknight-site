/* Shared conveniences. No tracking, no storage, no network calls. */
(function(){
"use strict";
var main=document.querySelector("main")||document.querySelector(".wrap");
if(main&&!main.id)main.id="main";
var topBtn=document.createElement("button");topBtn.className="dk-top";topBtn.type="button";topBtn.textContent="↑ Top";topBtn.setAttribute("aria-label","Back to top");
topBtn.addEventListener("click",function(){window.scrollTo({top:0,behavior:"smooth"});var h=document.querySelector("h1");if(h){h.setAttribute("tabindex","-1");h.focus({preventScroll:true});}});
document.body.appendChild(topBtn);
addEventListener("scroll",function(){topBtn.classList.toggle("show",scrollY>700);},{passive:true});
/* Generated contents for long reading pages */
var tocHost=document.querySelector("[data-dk-toc]");
if(tocHost){var heads=[].slice.call(document.querySelectorAll("h2"));if(heads.length>2){var nav=document.createElement("nav");nav.className="dk-toc";nav.setAttribute("aria-label","On this page");var label=document.createElement("strong");label.textContent="On this page:";nav.appendChild(label);
heads.forEach(function(h,i){if(!h.id)h.id="section-"+(i+1);var a=document.createElement("a");a.href="#"+h.id;a.textContent=h.textContent.trim();nav.appendChild(a);});
tocHost.appendChild(nav);}}
function wireSearch(inputId,items,statusId,emptyId){
 var input=document.getElementById(inputId);if(!input)return;
 var status=document.getElementById(statusId),empty=document.getElementById(emptyId);
 function run(){var q=input.value.trim().toLowerCase(),shown=0;
  items.forEach(function(el){var hit=!q||el.textContent.toLowerCase().indexOf(q)>-1;el.hidden=!hit;if(hit)shown++;});
  if(status)status.textContent=q?shown+" of "+items.length+" shown":"";
  if(empty)empty.hidden=shown!==0;}
 input.addEventListener("input",run);run();
}
/* FAQ (faq.html + homepage) */
wireSearch("faqSearch",[].slice.call(document.querySelectorAll("[data-faq-item]")),"faqStatus","faqEmpty");
var ex=document.getElementById("faqExpand"),co=document.getElementById("faqCollapse");
if(ex)ex.addEventListener("click",function(){document.querySelectorAll("[data-faq-item]").forEach(function(d){if(!d.hidden)d.open=true;});});
if(co)co.addEventListener("click",function(){document.querySelectorAll("[data-faq-item]").forEach(function(d){d.open=false;});});
/* Help topic search — topics are built by the page script, so observe once */
var helpSearch=document.getElementById("helpSearch");
if(helpSearch){var wire=function(){wireSearch("helpSearch",[].slice.call(document.querySelectorAll("#topics button")),"helpStatus","helpEmpty");};
 if(document.querySelector("#topics button"))wire();else new MutationObserver(function(m,o){if(document.querySelector("#topics button")){o.disconnect();wire();}}).observe(document.getElementById("topics"),{childList:true});}
var copyBtn=document.getElementById("copySummary");
if(copyBtn)copyBtn.addEventListener("click",function(){var t=document.getElementById("summary");if(!t)return;
 function done(){copyBtn.textContent="Copied — paste it into any email";setTimeout(function(){copyBtn.textContent="Copy message instead";},3000);}
 if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(t.value).then(done,function(){t.select();document.execCommand("copy");done();});
 else{t.select();document.execCommand("copy");done();}});
/* Example dashboard: search / type / status / sort / Free-vs-Knight */
var exList=document.getElementById("exampleDevices");
if(exList){var devices=[].slice.call(exList.querySelectorAll(".device")),q=document.getElementById("exSearch"),
 type=document.getElementById("exType"),sort=document.getElementById("exSort"),status=document.getElementById("exStatus"),empty=document.getElementById("exEmpty"),chip="all";
 function apply(){var shown=0;devices.forEach(function(d){var hit=(!q.value||d.textContent.toLowerCase().indexOf(q.value.toLowerCase())>-1)
   &&(type.value==="all"||d.dataset.type===type.value)&&(chip==="all"||d.dataset.status===chip);
  d.hidden=!hit;if(hit)shown++;});
  if(status)status.textContent=shown+" of "+devices.length+" sample devices shown";
  if(empty)empty.hidden=shown!==0;}
 [q,type].forEach(function(el){el.addEventListener("input",apply);});
 document.querySelectorAll("[data-ex-chip]").forEach(function(b){b.addEventListener("click",function(){chip=b.dataset.exChip;
  document.querySelectorAll("[data-ex-chip]").forEach(function(x){x.setAttribute("aria-pressed",String(x===b));});apply();});});
 sort.addEventListener("change",function(){var sorted=devices.slice().sort(function(a,b){
   if(sort.value==="name")return a.dataset.name.localeCompare(b.dataset.name);
   if(sort.value==="attention")return (a.dataset.status==="good")-(b.dataset.status==="good");
   return devices.indexOf(a)-devices.indexOf(b);});
  sorted.forEach(function(d){exList.appendChild(d);});apply();});
 devices.forEach(function(d){d.setAttribute("tabindex","0");d.setAttribute("role","button");d.setAttribute("aria-expanded","false");
  d.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();d.click();}});
  d.addEventListener("click",function(){setTimeout(function(){d.setAttribute("aria-expanded",String(d.querySelector(".detail").classList.contains("open")));},0);});});
 var view=document.getElementById("exView");
 if(view)view.addEventListener("click",function(){var free=exList.classList.toggle("free-view");
  view.textContent=free?"Showing Free view — tap for Knight view":"Showing Knight view — tap for Free view";
  view.setAttribute("aria-pressed",String(free));});
 apply();}
/* Pricing chooser */
document.querySelectorAll("[data-plan-choice]").forEach(function(b){b.addEventListener("click",function(){
 document.querySelectorAll("[data-plan-choice]").forEach(function(x){x.setAttribute("aria-pressed",String(x===b));});
 var msg=document.getElementById("planChoiceMsg");if(msg)msg.textContent=b.dataset.planChoice;
 var card=document.getElementById(b.dataset.target);if(card){card.scrollIntoView({behavior:"smooth",block:"center"});
  card.style.outline="3px solid #f5c542";setTimeout(function(){card.style.outline="";},2500);}});});
/* Cloak: filter + copy/print summary (answers never leave the tab) */
var cloakFilter=document.getElementById("cloakFilter");
if(cloakFilter){var applyCloak=function(){var v=cloakFilter.value;
 document.querySelectorAll("#checks .check").forEach(function(box){
  var pressed=box.querySelector('button[aria-pressed="true"]');var state=pressed?pressed.textContent.trim():"Not reviewed";
  box.hidden=!(v==="all"||(v==="attention"&&state==="Needs attention")||(v==="todo"&&state==="Not reviewed"));});};
 cloakFilter.addEventListener("change",applyCloak);
 new MutationObserver(applyCloak).observe(document.getElementById("checks"),{childList:true,subtree:true,attributes:true,attributeFilter:["aria-pressed"]});}
var cloakCopy=document.getElementById("cloakCopy");
if(cloakCopy)cloakCopy.addEventListener("click",function(){
 var lines=["DeviceKnight Cloak review (self-attestation, not verified settings)"];
 document.querySelectorAll("#checks .check").forEach(function(box){var t=box.querySelector('h3');var p=box.querySelector('button[aria-pressed="true"]');
  lines.push("- "+(t?t.textContent.trim():"Check")+": "+(p?p.textContent.trim():"Not reviewed"));});
 var done=function(){cloakCopy.textContent="Copied summary";setTimeout(function(){cloakCopy.textContent="Copy my summary";},3000);};
 if(navigator.clipboard)navigator.clipboard.writeText(lines.join("\n")).then(done,done);else done();});
/* Risk room checklist tally */
var rooms=document.querySelectorAll("[data-room-count]");
if(rooms.length){var tally=document.getElementById("roomTally");
 var runRooms=function(){var n=0;rooms.forEach(function(r){if(r.checked)n+=Number(r.value);});
  if(tally)tally.textContent=n?("That's about "+n+" connected things already — before the ones nobody remembers. The scan counts the real list."): "Tick the rooms you have — most homes are surprised.";
 };
 rooms.forEach(function(r){r.addEventListener("change",runRooms);});runRooms();}
/* Print buttons */
document.querySelectorAll("[data-print]").forEach(function(b){b.addEventListener("click",function(){window.print();});});
/* Mobile CTA dismiss (in-memory only) */
var dismiss=document.getElementById("mobileCtaDismiss");
if(dismiss)dismiss.addEventListener("click",function(){dismiss.parentElement.remove();document.body.style.paddingBottom="";});
})();
