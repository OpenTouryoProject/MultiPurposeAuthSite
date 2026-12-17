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
//* ファイル名        ：enable2fa.js
//* ファイル日本語名  ：認証アプリの 2FA を有効にする画面
//*
//* **Manage/EnableTwoFactorAuthenticator が読む。** 以前は画面のインラインのスクリプトだった。
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（画面のインラインのスクリプトを外に出した。CSP の script-src 'self'。#576）
//**********************************************************************************

// **QR コードにする URI は #qrCodeData の data-url で受ける**
//   （以前は JavaScript の文字列に、符号化せずに埋め込んでいた。#576）。
(function () {
    var el = document.getElementById("qrCode");
    var data = document.getElementById("qrCodeData");
    if (!el || !data) {
        return;
    }

    new QRCode(el,
        {
            text: data.getAttribute("data-url") || "",
            width: 150,
            height: 150
        });
})();
