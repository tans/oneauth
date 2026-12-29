(() => {
  const button = document.getElementById('resend-otp');
  if (!button) return;
  const seconds = Math.max(0, Number(button.dataset.seconds) || 0);
  const start = performance.now();
  let timer;
  function update() {
    const left = Math.max(0, Math.ceil(seconds - (performance.now()-start)/1000));
    button.disabled = left > 0;
    button.textContent = left ? left + ' 秒后重发' : button.dataset.label || '重新发送验证码';
    if (!left && timer) clearInterval(timer);
  }
  function resume() {
    if (timer) clearInterval(timer);
    update();
    if (button.disabled) timer=setInterval(update,250);
  }
  resume();
  document.defaultView?.addEventListener('pageshow',resume);
  button.form?.addEventListener('submit',()=>{
    button.disabled=true;button.textContent='发送中…';
    if(timer)clearInterval(timer);
  });
})();
