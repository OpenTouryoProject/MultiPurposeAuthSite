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
//* ファイル名        ：autosubmit.js
//* ファイル日本語名  ：自動で送る画面
//*
//* **form_post の応答・SAML2 の HTTP-POST Binding・RP-Initiated Logout の送り直しの画面が読む。**
//*   以前は body の onload="javascript: document.forms[0].submit();" だった。
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（画面のインラインのスクリプトを外に出した。CSP の script-src 'self'。#576）
//**********************************************************************************

// **印（data-mpas-autosubmit）の付いたフォームを、読み込みが終わったら送る。**
//   **送り先は画面を作ったサーバが決めた値**（RP の redirect_uri・SP の ACS など）で、ここでは読まない。
window.addEventListener("load", function () {
    var form = document.querySelector("form[data-mpas-autosubmit]");
    if (form) {
        form.submit();
    }
});
