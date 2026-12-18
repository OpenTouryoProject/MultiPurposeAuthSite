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
//* ファイル名        ：login.js
//* ファイル日本語名  ：サインインの画面
//*
//* **Account/Login が読む。** 以前は画面のインラインのスクリプトと、ボタンの onclick だった。
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（画面のインラインのスクリプトを外に出した。CSP の script-src 'self'。#576）
//**********************************************************************************

// **ボタンのハンドラは、ready を待たずに、この場で付ける**（document への委譲。#440）。
//   **ボタンは type="button" で、送信するのはこのハンドラだけ**である。
//   **jQuery 3 は $(function) をタイマーで後から呼ぶ**ので、それまでに押すと何も起きなかった
//   （読み込みの途中で押した利用者、適合性テストの自動操作のブラウザ。RT-440.1）。
$(document).on("click", "#normal_signin", function () {
    // button name
    $("#submitButtonName").val(this.value);
    // submit
    $("#LoginForm").submit();
});

// Id federationLogin
//  **ID 連携のボタンは、OIDC も SAML2 も、1 件でも n 件でも同じ扱い**（#292 の段階 1）。
//    **class で束ねる。** **id で束ねていた頃は、SAML2 のボタンに
//    ハンドラが付いておらず、ブラウザでは押しても何も起きなかった**
//    （E2E はフォームを直接 POST するので、気付けなかった）。
//  **サインインのボタンと同じく、ready を待たずに付ける**（#440）。
$(document).on("click", ".id_federation_button", function () {
    // button name
    $("#submitButtonName").val(this.value);
    // **どの上流か**（空なら既定）
    $("#IdpKey").val($(this).data("idp-key"));
    // submit
    $("#LoginForm").submit();
});

// WebAuthn（ボタンが在るとき＝FIDOServerMode が webauthn のときだけ）
if (document.getElementById("webauthn_signin")) {

    // 以前は onclick="getAssertion1()"・onclick="hideWarningAlert()"（ffWebauthn.js の関数）
    $(document).on("click", "#webauthn_signin", function () { getAssertion1(); });
    $(document).on("click", "#warning-alert .close", function () { hideWarningAlert(); });

    // body.onload代替
    detectFIDOSupport();

    if ($("#SequenceNo").val() === "0") {
        // getAssertion1();
    }
    else if ($("#SequenceNo").val() === "1") {
        // getAssertion2() -> verifyAssertion();
        getAssertion2();
    }
    else if ($("#SequenceNo").val() === "2") {
        verifiedAssertion();
    }
}
