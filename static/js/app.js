const input=document.getElementById('fileInput');
if(input){input.addEventListener('change',()=>{const label=document.getElementById('fileLabel');if(input.files.length)label.textContent=input.files[0].name;});}
const zone=document.querySelector('.drop-zone');
if(zone&&input){['dragenter','dragover'].forEach(e=>zone.addEventListener(e,ev=>{ev.preventDefault();zone.classList.add('dragging')}));['dragleave','drop'].forEach(e=>zone.addEventListener(e,ev=>{ev.preventDefault();zone.classList.remove('dragging')}));zone.addEventListener('drop',ev=>{if(ev.dataTransfer.files.length){input.files=ev.dataTransfer.files;input.dispatchEvent(new Event('change'));}})}
const form=document.getElementById('uploadForm');if(form)form.addEventListener('submit',()=>{const b=form.querySelector('button');b.disabled=true;b.textContent='Analyzing evidence…';});
