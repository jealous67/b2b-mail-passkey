"use strict";
const status = document.getElementById("status");
const confirm = document.getElementById("confirm");
const proofField = document.getElementById("proof");
const details = document.getElementById("details");
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const decode = (value) => {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Некорректный формат.");
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0));
};
const equal = (a,b) => a.length === b.length && a.every((v,i) => v === b[i]);
function field(parent, label, value, body = false) {
  const p = document.createElement("p");
  if (body) p.className = "body";
  p.textContent = label ? `${label}: ${value}` : value;
  parent.appendChild(p);
}
async function start() {
  if (!window.isSecureContext || !window.PublicKeyCredential) throw new Error("Открой эту ссылку в Safari на iPhone с настроенным passkey.");
  const params = new URLSearchParams(location.hash.slice(1));
  const challenge = decode(params.get("challenge") || "");
  const id = params.get("id") || "";
  const mode = params.get("mode");
  if (!/^[A-Za-z0-9_-]{20,100}$/.test(id)) throw new Error("Некорректный идентификатор.");
  if (!Number.isFinite(Number(params.get("expires"))) || Date.now()/1000 > Number(params.get("expires"))) throw new Error("Запрос истёк. Создай новый.");
  if (mode === "register") {
    if (challenge.length !== 32) throw new Error("Некорректный challenge регистрации.");
    status.textContent = "Создание passkey для локального подтверждения. Сохрани ключ на iPhone.";
    confirm.textContent = "Создать passkey";
  } else if (mode === "approve") {
    if (challenge.length !== 64) throw new Error("Некорректный challenge подтверждения.");
    let bytes = decode(params.get("snapshot") || "");
    if (params.get("zip") === "deflate") {
      if (!window.DecompressionStream) throw new Error("Открой ссылку в актуальном Safari.");
      const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate"));
      bytes = new Uint8Array(await new Response(stream).arrayBuffer());
      if (bytes.length > 20000) throw new Error("Слишком большой запрос.");
    }
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    if (!equal(digest, challenge.slice(32))) throw new Error("Письмо изменилось. Подтверждение заблокировано.");
    const snapshot = JSON.parse(new TextDecoder("utf-8", {fatal:true}).decode(bytes));
    if (snapshot.id !== id || !Array.isArray(snapshot.messages) || !snapshot.messages.length || snapshot.messages.length > 10) throw new Error("Состав партии недействителен.");
    status.textContent = "Проверь окончательное содержание. Passkey подпишет точный состав этой партии.";
    for (const mail of snapshot.messages) {
      const article = document.createElement("article");
      field(article,"Отправитель",mail.account);
      field(article,"Кому",mail.to);
      field(article,"Тема",mail.subject);
      field(article,"",mail.body,true);
      field(article,"Вложение",mail.attachment_name || "нет");
      if (mail.attachment_sha256) field(article,"SHA-256",mail.attachment_sha256);
      details.appendChild(article);
    }
    details.hidden = false;
  } else throw new Error("Некорректный режим.");
  // The fragment never goes to the static host. Remove it from visible URL/history.
  history.replaceState(null, "", location.pathname);
  confirm.disabled = false;
  confirm.addEventListener("click", async () => {
    confirm.disabled = true;
    try {
      let credential;
      if (mode === "register") {
        credential = await navigator.credentials.create({publicKey:{
          challenge, rp:{name:"Локальное подтверждение",id:location.hostname},
          user:{id:decode(params.get("user") || ""),name:"Владелец",displayName:"Владелец"},
          pubKeyCredParams:[{type:"public-key",alg:-7},{type:"public-key",alg:-257}],
          authenticatorSelection:{residentKey:"required",userVerification:"required",authenticatorAttachment:"platform"},
          timeout:120000,attestation:"none"
        }});
      } else {
        credential = await navigator.credentials.get({publicKey:{challenge,rpId:location.hostname,
          allowCredentials:[{type:"public-key",id:decode(params.get("credential") || "")}],
          userVerification:"required",timeout:120000}});
      }
      if (!credential) throw new Error("Passkey не подтверждён.");
      const response = credential.response;
      const envelope = {id,mode,credential:{id:credential.id,rawId:b64(credential.rawId),type:credential.type,response:{clientDataJSON:b64(response.clientDataJSON)},clientExtensionResults:credential.getClientExtensionResults()}};
      if (mode === "register") envelope.credential.response.attestationObject = b64(response.attestationObject);
      else Object.assign(envelope.credential.response,{authenticatorData:b64(response.authenticatorData),signature:b64(response.signature),userHandle:response.userHandle ? b64(response.userHandle) : null});
      const proof = b64(new TextEncoder().encode(JSON.stringify(envelope)));
      proofField.value = `${mode === "approve" ? "/approve " : ""}${proof}`;
      document.getElementById("result").hidden = false;
      status.textContent = "Подпись создана. Она действует только для этого запроса.";
    } catch (error) {
      status.textContent = `Подтверждение не выполнено. ${error.name || "Ошибка"}. Повтори или создай новый запрос.`;
      confirm.disabled = false;
    }
  });
}
const share = document.getElementById("share");
share.addEventListener("click", async () => {
  try { if (!navigator.share) throw new Error(); await navigator.share({text:proofField.value}); }
  catch { status.textContent = "Скопируй подпись и передай в личный чат бота или окно установки."; }
});
document.getElementById("copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(proofField.value); status.textContent = "Подпись скопирована."; }
  catch { proofField.select(); }
});
start().catch(error => { status.textContent = error.message || "Некорректный запрос."; });
