// Passkeys: the browser side of /app/passkeys. It asks us for options, calls
// navigator.credentials, and posts the answer back as an ordinary form, so
// the server's answer is an ordinary page.
(function () {
  "use strict";
  function enc(buf) {
    var s = "", b = new Uint8Array(buf);
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function dec(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var b = atob(s), out = new Uint8Array(b.length);
    for (var i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
    return out.buffer;
  }
  function csrf() { return document.querySelector("input[name=csrf]").value; }
  function say(msg) { var e = document.getElementById("passkey-status"); if (e) e.textContent = msg; }
  function post(action, fields) {
    var f = document.createElement("form");
    f.method = "post"; f.action = action;
    Object.keys(fields).forEach(function (k) {
      var i = document.createElement("input");
      i.type = "hidden"; i.name = k; i.value = fields[k];
      f.appendChild(i);
    });
    document.body.appendChild(f);
    f.submit();
  }
  function options(purpose) {
    return fetch("/app/passkeys/options", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf: csrf(), purpose: purpose })
    }).then(function (r) {
      if (!r.ok) throw new Error("the server refused (" + r.status + ")");
      return r.json();
    });
  }
  function ids(list) { return (list || []).map(function (c) { return { type: c.type, id: dec(c.id) }; }); }
  if (!window.PublicKeyCredential) { say("This browser does not support passkeys."); return; }
  var add = document.getElementById("passkey-add");
  if (add) add.addEventListener("click", function (ev) {
    ev.preventDefault();
    say("Follow your browser's prompt…");
    options("register").then(function (o) {
      o.challenge = dec(o.challenge);
      o.user.id = dec(o.user.id);
      o.excludeCredentials = ids(o.excludeCredentials);
      return navigator.credentials.create({ publicKey: o });
    }).then(function (cred) {
      post("/app/passkeys/register", {
        csrf: csrf(), name: (document.getElementById("passkey-name") || {}).value || "passkey",
        client_data: enc(cred.response.clientDataJSON), attestation: enc(cred.response.attestationObject)
      });
    }).catch(function (e) { say("No passkey was added: " + e.message); });
  });
  var verify = document.getElementById("passkey-verify");
  if (verify) verify.addEventListener("click", function (ev) {
    ev.preventDefault();
    say("Follow your browser's prompt…");
    options("assert").then(function (o) {
      o.challenge = dec(o.challenge);
      o.allowCredentials = ids(o.allowCredentials);
      return navigator.credentials.get({ publicKey: o });
    }).then(function (cred) {
      post("/app/passkeys/assert", {
        csrf: csrf(), id: enc(cred.rawId), client_data: enc(cred.response.clientDataJSON),
        authenticator_data: enc(cred.response.authenticatorData), signature: enc(cred.response.signature),
        next: verify.getAttribute("data-next") || ""
      });
    }).catch(function (e) { say("Not verified: " + e.message); });
  });
})();
