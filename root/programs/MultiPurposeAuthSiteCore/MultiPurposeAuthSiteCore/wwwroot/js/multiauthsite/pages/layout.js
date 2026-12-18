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
//* ファイル名        ：layout.js
//* ファイル日本語名  ：画面の共通の処理
//*
//* **_Layout が head で読む。** 以前は _Layout のインラインのスクリプト・body の onload・ボタンの onclick・フォームの onsubmit だった。
//*   フォームの onsubmit（HTML ヘルパの属性）も、ここで付ける。
//*   **CSP の script-src 'self' はインラインのスクリプトと on* 属性を動かさない**ので、ここで付ける。
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（画面のインラインのスクリプトを外に出した。CSP の script-src 'self'。#576）
//**********************************************************************************

// **JavaScript から使うサイトのルート**（Open棟梁 の common.js が使う）。
//   値は、この script 要素の data-base-url で受ける（以前は _Layout のインラインのスクリプトで定義した）。
var baseUrl = (document.currentScript && document.currentScript.getAttribute("data-base-url")) || "/";

// **body の onload の代わり**（Open棟梁 の初期化）
window.addEventListener("load", function () {
    Fx_Document_OnLoad();
    Fx_AdjustStyle();
});

// **画面を移る要素**（ヘッダのボタン、メニュー）。
//   以前は onclick="window.location.href = '…'" だった。行き先は data-mpas-href で受ける。
//   **document への委譲で、読み込みの途中でも効く**（#440 と同じ）。
document.addEventListener("click", function (e) {
    var el = (e.target && e.target.closest) ? e.target.closest("[data-mpas-href]") : null;
    if (el) {
        window.location.href = el.getAttribute("data-mpas-href");
    }
});

// **フォームを送るときの Open棟梁 の処理**（送信中のダイアログなど）。
//   以前は、HTML ヘルパの属性で onsubmit="Fx_OnSubmit();" だった（戻り値は使っていなかったので、送信は止めない）。
//   **印（data-mpas-onsubmit）の付いたフォームだけ**に呼ぶ（以前と同じフォーム）。
document.addEventListener("submit", function (e) {
    var form = e.target;
    if (form && form.hasAttribute && form.hasAttribute("data-mpas-onsubmit")) {
        Fx_OnSubmit();
    }
});
