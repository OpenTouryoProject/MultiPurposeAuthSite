//**********************************************************************************
//* Copyright (C) 2026 Hitachi Solutions,Ltd.
//**********************************************************************************

#region Apache License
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
//
#endregion

//**********************************************************************************
//* クラス名        ：SharedUserClientList
//* クラス日本語名  ：共有のテスト利用者のクライアントの一覧を、同時に変えないテストの組
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/29  玄人 幸道         新規（#597）
//**********************************************************************************

using Xunit;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>共有のテスト利用者のクライアントの一覧を、同時に変えないテストの組（#597）</summary>
    /// <remarks>
    /// **`RT-277.9` は、共有のテスト利用者のクライアントの一覧の件数を数える**（`ManageSaml2OAuth2DataTests`）。
    /// **同じ利用者でクライアントを登録するテスト（`AdvisoryTypeTests` の `RT-597.2`・`RT-597.6`）と同時に動くと、件数が増えて落ちる**ので、
    /// **この組に入れたクラスは、互いに同時には動かさない**（xUnit の Collection）。
    /// **使い捨ての利用者（`ThrowawayUser`）は、管理画面からクライアントを登録できない**ので、利用者を分けてはいない。
    /// </remarks>
    [CollectionDefinition(SharedUserClientList.Name)]
    public class SharedUserClientList
    {
        /// <summary>組の名前</summary>
        public const string Name = "SharedUserClientList";
    }
}
