// 匯入漏洞資料：以 PUT 傳原始檔案（CSP 不允許 inline script，所以放在獨立檔案）
document.addEventListener('DOMContentLoaded', function () {
  var form = document.getElementById('vuln-import');
  if (!form) return;
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var file = form.querySelector('input[type=file]').files[0];
    if (!file) return;
    var status = document.getElementById('import-status');
    var button = form.querySelector('button');
    if (file.size > 64 * 1024 * 1024) {
      status.textContent = '檔案超過 64 MiB 上限';
      return;
    }
    button.disabled = true;
    status.textContent = '匯入中…';
    fetch('/vulnerabilities/sources/import', {
      method: 'PUT',
      headers: { 'X-CSRF-Token': form.dataset.csrf },
      body: file
    }).then(function (r) {
      if (r.status === 204) {
        location.href = '/vulnerabilities/sources?imported=true';
        return;
      }
      button.disabled = false;
      if (r.redirected) {
        status.textContent = '登入已過期，請重新登入後再匯入';
        return;
      }
      return r.text().then(function (t) { status.textContent = '匯入失敗：' + t; });
    }).catch(function () {
      button.disabled = false;
      status.textContent = '匯入失敗：連線中斷';
    });
  });
});
