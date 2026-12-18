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
//* ファイル名        ：addwebauthn.js
//* ファイル日本語名  ：WebAuthn の資格情報の登録の画面
//*
//* **Manage/AddWebAuthnData が読む。** 以前は画面のインラインのスクリプトと、onclick・onchange だった。
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（画面のインラインのスクリプトを外に出した。CSP の script-src 'self'。#576）
//**********************************************************************************

// 以前は onchange="detectFIDOUserVerifyingPlatformSupport()"・onclick="hideWarningAlert()"・onclick="makeCredential1()"（ffWebauthn.js の関数）
$(document).on("change", "#select-authenticator", function () { detectFIDOUserVerifyingPlatformSupport(); });
$(document).on("click", "#warning-alert .close", function () { hideWarningAlert(); });
$(document).on("click", "#register-button", function () { makeCredential1(); });

// body.onload代替
detectFIDOSupport();

if ($("#sequenceNo").val() === "0") {
    // makeCredential1();
}
else if ($("#sequenceNo").val() === "1") {
    // makeCredential2() -> registerNewCredential();
    makeCredential2();
}
else if ($("#sequenceNo").val() === "2") {
    registeredNewCredential();
}
