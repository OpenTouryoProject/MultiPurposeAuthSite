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
//* ファイル名        ：clientauthflow.js
//* ファイル日本語名  ：Client Credentials の自己テストの画面（テスト用）
//*
//* **Home/OAuth2ClientAuthenticationFlow が読む。** 以前は画面のインラインのスクリプトだった。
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
var token = "";

function CallOAuthAPI(url, httpMethod, postdata) {
    alert(
        "<httpMethod>" + "\n" + httpMethod + "\n" +
        "<url>" + "\n" + url + "\n" +
        "<token>" + "\n" + token);

    $.ajax({
        type: httpMethod,
        url: url,
        crossDomain: true,
        headers: {
            'Authorization': 'Bearer ' + token
        },
        data: postdata,
        xhrFields: {
            withCredentials: true
        },
        success: function (responseData, textStatus, jqXHR) {
            alert(textStatus + ', ' + JSON.stringify(responseData));
        },
        error: function (responseData, textStatus, errorThrown) {
            alert(textStatus + ', ' + errorThrown.message);
        }
    });
}

$(function () {
    // access_token
    // access_token (Bearer Token) を使用して
    // ResourceServerのWebAPIにアクセスする。
    //   **値は #OAuth2UserInfoEndpoint の data-access-token で受ける**（以前は JavaScript の文字列に埋め込んだ。#576）
    token = $('#OAuth2UserInfoEndpoint').attr('data-access-token') || '';

    // OAuth2UserInfoEndpoint
    $('#OAuth2UserInfoEndpoint').on('click', function () {
        CallOAuthAPI($('#OAuth2UserInfoEndpoint').attr("url"), 'get', null);
    });

});
