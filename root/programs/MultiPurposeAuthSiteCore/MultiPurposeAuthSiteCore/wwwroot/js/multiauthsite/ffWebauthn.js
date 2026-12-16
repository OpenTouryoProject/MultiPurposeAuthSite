// https://github.com/abergs/fido2-net-lib/blob/master/Fido2Demo/wwwroot/js/webauthn.js

//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
//**********************************************************************************

// Apache License
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License. 
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//**********************************************************************************
//* ファイル名        ：ffWebauthn.js
//* ファイル日本語名  ：webauthn処理（Form Post用
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2019/03/0?  西野 大介         新規作成
//*  2026/10/07  玄人 幸道         fido2-net-lib 4.2.0 に合わせた（#137）
//*  2026/12/15  玄人 幸道         userVerification を画面で選ばせず、送らないようにした（サーバが required に決める。#561）。UV のプラットフォーム認証器の検出の typeof の抜けを直した
//*  2026/12/16  玄人 幸道         SweetAlert（第三者の CDN から読んでいた）のダイアログを、画面の中の表示（showProgress / hideProgress）に置き換えた（RFC 9700 §4.2.4。#548）
//**********************************************************************************

//**********************************************************************************
// インターフェイス
//**********************************************************************************
// Input items
// - button
//   - #register-button
//   - #webauthn_signin
// - hidden
//   - #userName
//   - #inputUsername
// - select and checkbox
//   - #select-attestation
//   - #select-authenticator
//   - #checkbox-residentCredentials
// Output items
// - alert
//   - #error-alert
//   - #error-alert-msg
//   - #warning-alert
//   - #warning-alert-msg

//**********************************************************************************
// 初期化
//**********************************************************************************
if (window.location.protocol !== "https:") {
    showErrorAlert("Please use HTTPS");}

// input object
var input = {
    attestationType: null,
    authenticatorAttachment: null,
    requireResidentKey: null,

    user: {
        name: "",
        displayName: ""
    }
};

// ---------------------------------------------------------------
// 冒頭で実行
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function setInput() {
    
    let username = $("#userName").val();

    if (username) {
        localStorage["userId"] = username;
        input.attestationType = $('#select-attestation').find(':selected').val();
        input.authenticatorAttachment = $('#select-authenticator').find(':selected').val();
        input.requireResidentKey = $("#checkbox-residentCredentials").is(':checked');
    }
    else {
        // サインイン画面（/Account/Login）。
        // **入力欄（#Email）を優先する**（#137）。
        //   **以前は localStorage だけを見ていた**ので、
        //   **登録したブラウザ以外では利用者名が決まらなかった。**
        username = $("#Email").val() || localStorage["userId"] || "";
    }

    input.user.name = username.toLowerCase().replace(/\s/g, '');
    input.user.displayName = username.toLowerCase();
}

// ---------------------------------------------------------------
// FIDOサポートの検出
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function detectFIDOSupport() {
    if (window.PublicKeyCredential === undefined || typeof window.PublicKeyCredential !== "function") {
        $('#register-button').attr("disabled", true);
        $('#webauthn_signin').attr("disabled", true);
        showErrorAlert("WebAuthn is not currently supported on this browser.");
        return;
    }
}

// ---------------------------------------------------------------
// FIDOUserVerifyingPlatformサポートの検出
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function detectFIDOUserVerifyingPlatformSupport() {
    //  **`typeof` が抜けていて、常に「使えない」と警告していた**（#561 で、platform を選ぶと警告するようになったので、併せて直した）。
    if (typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== "function") {
        markPlatformAuthenticatorUnavailable();
    } else if (typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === "function") {
        window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().then(function (available) {
            if (!available) {
                markPlatformAuthenticatorUnavailable();
            }
        }).catch(function (e) {
            markPlatformAuthenticatorUnavailable();
        });
    }
}

// ---------------------------------------------------------------
// markPlatformAuthenticatorUnavailable
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function markPlatformAuthenticatorUnavailable() {
    var authenticator_attachment = $('#select-authenticator').find(':selected').val();
    // **利用者の確認（userVerification）は、サーバが常に required にする**（#561）。
    if (authenticator_attachment === "platform") {
        showWarningAlert("User verifying platform authenticators are not currently supported on this browser.");
    }
}

//**********************************************************************************
// Alert
//**********************************************************************************
// ---------------------------------------------------------------
// showProgress
// ---------------------------------------------------------------
// 引数    title, text, imageUrl（無ければ null）, cssClass（無ければ alert-info）
// 戻り値  －
// ---------------------------------------------------------------
// **以前は SweetAlert のダイアログを、第三者の CDN から読んで出していた**（#548）。
// **サインインの画面に第三者のスクリプトを置かない**（RFC 9700 §4.2.4）ため、画面の中に出す。
// **文言は textContent で入れる**（HTML として書かない）。**画面（cshtml）に要素を足さずに済むよう、ここで作る。**
function showProgress(title, text, imageUrl, cssClass) {
    hideProgress();

    // **出している間は、登録・サインインのボタンを押せなくする**（#548）。
    //   **以前のダイアログはモーダルで、待っている間にボタンをもう一度押せなかった**
    //   （押せると navigator.credentials.create / get が重なって走る）。**hideProgress で戻す。**
    $('#register-button').prop("disabled", true);
    $('#webauthn_signin').prop("disabled", true);

    let box = document.createElement("div");
    box.id = "webauthn-progress";
    box.className = "alert " + (cssClass ? cssClass : "alert-info");
    box.setAttribute("role", "status");

    let heading = document.createElement("strong");
    heading.textContent = title;
    box.appendChild(heading);

    let message = document.createElement("div");
    message.textContent = text;
    box.appendChild(message);

    if (imageUrl) {
        let image = document.createElement("img");
        image.src = imageUrl;
        image.alt = "";
        image.style.maxWidth = "120px";
        box.appendChild(image);
    }

    // **エラーの表示（#error-alert）の前に置く。** 無い画面では、本文の末尾に置く。
    let anchor = document.getElementById("error-alert");
    if (anchor && anchor.parentNode) {
        anchor.parentNode.insertBefore(box, anchor);
    } else {
        document.body.appendChild(box);
    }
}
// ---------------------------------------------------------------
// hideProgress
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function hideProgress() {
    let box = document.getElementById("webauthn-progress");
    if (box && box.parentNode) {
        box.parentNode.removeChild(box);

        // **showProgress が止めたボタンを戻す**（表示が無いときは触らない。detectFIDOSupport が止めたものを戻さない）。
        $('#register-button').prop("disabled", false);
        $('#webauthn_signin').prop("disabled", false);
    }
}
// ---------------------------------------------------------------
// showErrorAlert
// ---------------------------------------------------------------
// 引数    msg
// 戻り値  －
// ---------------------------------------------------------------
function showErrorAlert(msg) {
    $("#error-alert-msg").text(msg);
    $("#error-alert").show();
}
// ---------------------------------------------------------------
// hideErrorAlert
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function hideErrorAlert() {
    $("#error-alert").hide();
}

// ---------------------------------------------------------------
// showWarningAlert
// ---------------------------------------------------------------
// 引数    msg
// 戻り値  －
// ---------------------------------------------------------------
function showWarningAlert(msg) {
    $("#warning-alert-msg").text(msg);
    $("#warning-alert").show();
}

// ---------------------------------------------------------------
// hideWarningAlert
// ---------------------------------------------------------------
// 引数    msg
// 戻り値  －
// ---------------------------------------------------------------
function hideWarningAlert() {
    $("#warning-alert").fadeOut(200);
}

// ---------------------------------------------------------------
// webauthn.makeCredentialの前半
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function makeCredential1() {

    // ログ
    Fx_DebugOutput("enter makeCredential method", null);

    // 初期処理
    setInput();
    hideErrorAlert();
    hideWarningAlert();
    
    // POST JSONデータ生成
    // https://fidoalliance.org/specs/fido-v2.0-rd-20180702/fido-server-v2.0-rd-20180702.html#example-credential-creation-options
    const data = {
        username: input.user.name,
        displayName: input.user.name,
        authenticatorSelection: {
            residentKey: input.requireResidentKey,
            authenticatorAttachment: input.authenticatorAttachment
        },
        attestation: input.attestationType
    };

    // ログ
    Fx_DebugOutput("makeCredential - data:", data);

    // データのPOST
    $("#fido2Data").val(JSON.stringify(data));
    $("form").submit();
}

// ---------------------------------------------------------------
// webauthn.makeCredentialの後半
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function makeCredential2() {

    let publicKeyCredentialCreationOptions = JSON.parse($("#fido2Data").val());

    // Normal
    Fx_DebugOutput("registerNewCredential - publicKeyCredentialCreationOptions 1:", publicKeyCredentialCreationOptions);

    if (publicKeyCredentialCreationOptions.status !== "ok") {
        showErrorAlert(publicKeyCredentialCreationOptions.errorMessage);
        return;
    }

    // JSON to CredentialCreationOptions

    // To ArrayBuffer
    publicKeyCredentialCreationOptions.challenge = Fx_CoerceToArrayBuffer(publicKeyCredentialCreationOptions.challenge);
    publicKeyCredentialCreationOptions.user.id = Fx_CoerceToArrayBuffer(publicKeyCredentialCreationOptions.user.id);
    publicKeyCredentialCreationOptions.excludeCredentials = publicKeyCredentialCreationOptions.excludeCredentials.map((c) => {
        c.id = Fx_CoerceToArrayBuffer(c.id);
        return c;
    });
    // null -> undefined
    if (publicKeyCredentialCreationOptions.authenticatorSelection.authenticatorAttachment === null)
        publicKeyCredentialCreationOptions.authenticatorSelection.authenticatorAttachment = undefined;

    // 引数
    Fx_DebugOutput("registerNewCredential - publicKeyCredentialCreationOptions 2:", publicKeyCredentialCreationOptions);

    // 進み具合の表示（#548。以前は SweetAlert のダイアログ）。
    //   **以前のダイアログの「キャンセル」は、WebAuthn の呼び出しを止めていなかった**（閉じるだけ）ので、出さない。
    //   **止めるのは、ブラウザ（認証器）のダイアログ**である。
    let confirmed = true;
    showProgress('Registering...', 'Tap your security key to finish registration.', "/images/securitykey.min.svg");

    // Credential Management API (navigator.credentials.create)
    if (confirmed) {
        navigator.credentials.create({
            publicKey: publicKeyCredentialCreationOptions

        }).then(function (authenticatorAttestationResponse) {
            // 戻り値
            Fx_DebugOutput("registerNewCredential - authenticatorAttestationResponse:", authenticatorAttestationResponse);
            // サーバーに登録
            registerNewCredential(authenticatorAttestationResponse);

        }).catch(function (err) {
            // 戻り値
            Fx_DebugOutput("registerNewCredential - err:", err);
            hideProgress();
            showErrorAlert(err.message ? err.message : err);

        });
    }
}

// ---------------------------------------------------------------
// navigator.credentials.createの結果を登録する。
// ---------------------------------------------------------------
// 引数    authenticatorAttestationResponse
// 戻り値  －
// ---------------------------------------------------------------
function registerNewCredential(authenticatorAttestationResponse) {

    // ログ
    Fx_DebugOutput("enter registerNewCredential method", null);

    // 入力
    let attestationObject = Fx_CoerceToBase64Url(authenticatorAttestationResponse.response.attestationObject);
    let clientDataJSON = Fx_CoerceToBase64Url(authenticatorAttestationResponse.response.clientDataJSON);
    let rawId = Fx_CoerceToBase64Url(authenticatorAttestationResponse.rawId);

    // POST JSONデータ生成
    // **キー名は W3C のものをそのまま使う**（#137）。
    //   **4.x の直列化は System.Text.Json で、既定で大文字小文字を区別する。**
    //   **以前の `AttestationObject` / `clientDataJson` では読めず、
    //   "missing required properties" で落ちる。**
    const data = {
        id: authenticatorAttestationResponse.id,
        rawId: rawId,
        type: authenticatorAttestationResponse.type,
        clientExtensionResults: authenticatorAttestationResponse.getClientExtensionResults(),
        response: {
            attestationObject: attestationObject,
            clientDataJSON: clientDataJSON
        }
    };

    // ログ
    Fx_DebugOutput("registerNewCredential - data:", data);

    // データのPOST
    $("#fido2Data").val(JSON.stringify(data));
    $("form").submit();
}

// ---------------------------------------------------------------
// navigator.credentials.createの結果を登録結果
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function registeredNewCredential() {

    let responseJson = JSON.parse($("#fido2Data").val());

    // Normal
    Fx_DebugOutput("registerNewCredential - responseJson:", responseJson);

    if (responseJson.status !== "ok") {
        hideProgress();
        showErrorAlert(responseJson.errorMessage);
        return;
    }

    // 成功の表示（#548。以前は SweetAlert のダイアログ。2 秒出してから送るのは同じ）。
    showProgress('Registration Successful!', 'You\'ve registered successfully.', null, "alert-success");
    setTimeout(function () {
        $("form").submit();
    }, 2000);
}

// ---------------------------------------------------------------
// navigator.credentials.getを実行する。
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function getAssertion1() {

    // ログ
    Fx_DebugOutput("enter getAssertion method", null);

    // 初期処理
    setInput();
    hideErrorAlert();
    hideWarningAlert();
    
    // POST JSONデータ生成
    var data = {
        username: input.user.name
    };

    // ログ
    Fx_DebugOutput("getAssertion - data:", data);

    // データのPOST
    $("#Fido2Data").val(JSON.stringify(data));
    $("#submitButtonName").val("webauthn_signin");
    $("#LoginForm").submit();
}

// ---------------------------------------------------------------
// navigator.credentials.getを実行する。
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function getAssertion2() {

    let publicKeyCredentialRequestOptions = JSON.parse($("#Fido2Data").val());

    // Normal
    Fx_DebugOutput("getAssertion - publicKeyCredentialRequestOptions 1:", publicKeyCredentialRequestOptions);

    if (publicKeyCredentialRequestOptions.status !== "ok") {
        showErrorAlert(publicKeyCredentialRequestOptions.errorMessage);
        return;
    }

    // JSON to PublicKeyCredentialRequestOptions
    // **base64url → base64 の置換は Fx_CoerceToArrayBuffer がやる**ので、
    // **ここで先にやる必要は無い**（#137 で落とした）。
    publicKeyCredentialRequestOptions.challenge =
        Fx_CoerceToArrayBuffer(publicKeyCredentialRequestOptions.challenge);

    publicKeyCredentialRequestOptions.allowCredentials.forEach(function (listItem) {
        listItem.id = Fx_CoerceToArrayBuffer(listItem.id);
    });

    Fx_DebugOutput("getAssertion - publicKeyCredentialRequestOptions 2:", publicKeyCredentialRequestOptions);

    // 進み具合の表示（#548。以前は SweetAlert のダイアログ。「キャンセル」を出さない理由は、登録と同じ）。
    showProgress('Logging In...', 'Tap your security key to login.', "/images/securitykey.min.svg");

    // Credential Management API (navigator.credentials.get)
    navigator.credentials.get({
        publicKey: publicKeyCredentialRequestOptions

    }).then(function (authenticatorAttestationResponse) {
        console.log("getAssertion - authenticatorAttestationResponse:");
        console.log(authenticatorAttestationResponse);
        console.log(JSON.stringify(authenticatorAttestationResponse));

        // サーバーで検証
        verifyAssertion(authenticatorAttestationResponse);
    }).catch(function (err) {
        console.log(err);
        showErrorAlert(err.message ? err.message : err);
        hideProgress();
    });
}

// ---------------------------------------------------------------
// navigator.credentials.getの結果を取得する。
// ---------------------------------------------------------------
// 引数    authenticatorAttestationResponse
// 戻り値  －
// ---------------------------------------------------------------
function verifyAssertion(authenticatorAttestationResponse) {

    // ログ
    Fx_DebugOutput("enter verifyAssertion method", null);

    // Move data into Arrays incase it is super long
    let authData = Fx_CoerceToBase64Url(authenticatorAttestationResponse.response.authenticatorData);
    let clientDataJSON = Fx_CoerceToBase64Url(authenticatorAttestationResponse.response.clientDataJSON);
    let rawId = Fx_CoerceToBase64Url(authenticatorAttestationResponse.rawId);
    let sig = Fx_CoerceToBase64Url(authenticatorAttestationResponse.response.signature);
    // **userHandle はレジデント・キーのときだけ返る**（無ければ null）。
    let userHandle = authenticatorAttestationResponse.response.userHandle
        ? Fx_CoerceToBase64Url(authenticatorAttestationResponse.response.userHandle) : null;

    // **キー名は W3C のものをそのまま使う**（#137。registerNewCredential と同じ）。
    const data = {
        id: authenticatorAttestationResponse.id,
        rawId: rawId,
        type: authenticatorAttestationResponse.type,
        clientExtensionResults: authenticatorAttestationResponse.getClientExtensionResults(),
        response: {
            authenticatorData: authData,
            clientDataJSON: clientDataJSON,
            signature: sig,
            userHandle: userHandle
        }
    };

    // ログ
    Fx_DebugOutput("verifyAssertion - data:", data);

    // データのPOST
    $("#Fido2Data").val(JSON.stringify(data));
    $("#submitButtonName").val("webauthn_signin");
    $("#LoginForm").submit();
}

// ---------------------------------------------------------------
// navigator.credentials.getの結果を検証する。
// ---------------------------------------------------------------
// 引数    －
// 戻り値  －
// ---------------------------------------------------------------
function verifiedAssertion() {

    let responseJson = JSON.parse($("#Fido2Data").val());

    // Normal
    Fx_DebugOutput("verifyAssertion - responseJson:", responseJson);

    if (responseJson.status !== "ok") {
        hideProgress();
        showErrorAlert(responseJson.errorMessage);
        return;
    }
}