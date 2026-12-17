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
//* ファイル名        ：implicitclient.js
//* ファイル日本語名  ：Implicit・Hybrid の自己テストの画面（テスト用）
//*
//* **Account/OAuth2ImplicitGrantClient が読む。** 以前は画面のインラインのスクリプトだった。
//*   この画面はテスト用で、bearer token を露見させる。本番環境に提供しないこと。
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（画面のインラインのスクリプトを外に出した。CSP の script-src 'self'。#576）
//**********************************************************************************

var fragment = "";

function CallOAuthAPI(url, token, requestData) {
    alert(
        "<url>" + "\n" + url + "\n" +
        "<token>" + "\n" + token + "\n" +
        "<data>" + "\n" + requestData);

    var authorizationHeaders = null;

    if (token) {
        authorizationHeaders = { 'Authorization': 'Bearer ' + token };

        $.ajax({
            type: 'get',
            url: url,
            crossDomain: true,
            headers: authorizationHeaders,
            success: function (responseData, textStatus, jqXHR) {
                alert(textStatus + ', ' + JSON.stringify(responseData));
            },
            error: function (responseData, textStatus, errorThrown) {
                alert(textStatus + ', ' + errorThrown.message);
            }
        });
    }
    else {
        $.ajax({
            type: 'post',
            url: url,
            crossDomain: true,
            data: requestData,
            success: function (responseData, textStatus, jqXHR) {
                alert(textStatus + ', ' + JSON.stringify(responseData));
            },
            error: function (responseData, textStatus, errorThrown) {
                alert(textStatus + ', ' + errorThrown.message);
            }
        });
    }
}

$(function () {

    // フラグメントを取得し、
    fragment = getFragment();

    //alert("location.hash : " + window.location.hash);
    //alert("Objected fragment : " + JSON.stringify(fragment));

    // **フラグメントは外（URL を作った者）が決める値なので、HTML として書かない**（#558）。
    //   innerHTML に書くと、`<img onerror=...>` のような値で、OP のオリジンでスクリプトが動いた。
    document.getElementById("debug").textContent
        = "Objected fragment : " + JSON.stringify(fragment);

    // 「access_token」（Bearer Token）が
    // "露見"しないようwindow.location.hashを消去。
    // ~~~~~~
    window.location.hash = fragment.state || '';

    // OAuthGetUserClaimsWebAPI
    //   access_token (Bearer Token) を使用して
    //   AuthorizationServerのWebAPIにアクセスする。
    $('#OAuth2UserInfoEndpoint').on('click', function () {
        CallOAuthAPI($('#OAuth2UserInfoEndpoint').attr("url"), fragment.access_token, null);
    });

    // TestHybridFlowWebAPI
    //   Hybridのテスト用のAuthorizationServerのWebAPIにアクセスする。
    $('#TestHybridFlowWebAPI').on('click', function () {
        CallOAuthAPI($('#TestHybridFlowWebAPI').attr("url"), null, 'code=' + fragment.code);
    });
});
