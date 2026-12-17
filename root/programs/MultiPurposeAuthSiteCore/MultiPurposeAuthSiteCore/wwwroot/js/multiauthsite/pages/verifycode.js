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
//* ファイル名        ：verifycode.js
//* ファイル日本語名  ：2FA のコードの画面（プッシュの承認の待ち受け）
//*
//* **Account/VerifyCode が読む（MobileApp のときだけ）。** 以前は画面のインラインのスクリプトだった。
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（画面のインラインのスクリプトを外に出した。CSP の script-src 'self'。#576）
//**********************************************************************************

(function () {
    // 承認されたか、認証サイトに定期的に尋ねる。
    // **待っているのはブラウザ**で、認証デバイスは /2fa_result に承認を送るだけ。
    //   **値は #pushWaiting の data-* 属性で受ける**（以前は JavaScript の文字列として埋め込んだ。#294）。
    //   **チェックボックスは、尋ねるたびに読む**（読み込んだ時点の値に固定しない）。
    var p = document.getElementById("pushWaiting");
    if (!p) {
        return;
    }

    var url = p.getAttribute("data-status-url");
    var returnUrl = p.getAttribute("data-return-url") || "";
    var rememberMe = p.getAttribute("data-remember-me") === "true" ? "true" : "false";

    function statusUrl() {
        return url
            + "?returnUrl=" + encodeURIComponent(returnUrl)
            + "&rememberMe=" + rememberMe
            + "&rememberBrowser=" + !!(document.getElementById("RememberBrowser") || {}).checked;
    }

    var timer = setInterval(function () {
        fetch(statusUrl(), { credentials: "same-origin" })
            .then(function (res) { return res.ok ? res.json() : null; })
            .then(function (data) {
                if (data && data.approved && data.redirectUrl) {
                    clearInterval(timer);
                    window.location.href = data.redirectUrl;
                }
            })
            .catch(function () { /* 一時的な失敗は無視して、次回に試す */ });
    }, 2000);

    // 放置されたままにしない（2FA のコードの有効期間に合わせる）。
    setTimeout(function () {
        clearInterval(timer);
        p.textContent = "自動での承認の待ち受けを終了しました。コードを入力してください。";
    }, 3 * 60 * 1000);
})();
