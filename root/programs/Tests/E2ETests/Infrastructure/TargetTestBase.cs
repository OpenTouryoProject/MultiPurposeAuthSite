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
//* クラス名        ：TargetTestBase
//* クラス日本語名  ：net10.0版 / net48版 の双方に同じテストを流す基底クラス
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/08  玄人 幸道         新規（E2Eテスト基盤）
//*  2026/10/04  玄人 幸道         クライアント作成時に種データを作らせる（#264）
//*  2026/12/03  玄人 幸道         起動していない対象を Skip して対象を返す ReachableTarget を足した（ブラウザのテストが Linux で net48 版を Skip せずに落ちた。#457）
//*  2026/12/04  玄人 幸道         作ったレポータを ResponseShape に控え、すべての応答の形の判定をそのテストの報告に書かせる（#469）
//*  2026/12/15  玄人 幸道         ほかのクラス（ThrowawayUser）からクライアントを作る口 ClientFor を足した（#559）
//**********************************************************************************

using System.Collections.Generic;
using System.Threading.Tasks;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// テスト対象（net10.0版 / net48版）をパラメタにして、同じテストを両方に流す。
    ///
    /// このリポジトリはクロスコンパイルで下位互換版を維持しているため、
    /// 「片方だけ直っている」状態を検出できることを最優先にしている。
    ///
    /// 起動していない対象は Skip する（net48版はIIS Expressでの手動起動が前提のため）。
    /// </summary>
    public abstract class TargetTestBase
    {
        /// <summary>テストの出力</summary>
        protected ITestOutputHelper Output { get; }

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        protected TargetTestBase(ITestOutputHelper output)
        {
            this.Output = output;
        }

        /// <summary>両方のテスト対象</summary>
        public static IEnumerable<object[]> AllTargets
        {
            get
            {
                yield return new object[] { TestEnv.CoreKey };
                yield return new object[] { TestEnv.NetFxKey };
            }
        }

        /// <summary>net10.0版のみ</summary>
        public static IEnumerable<object[]> CoreOnly
        {
            get
            {
                yield return new object[] { TestEnv.CoreKey };
            }
        }

        /// <summary>
        /// テストの内容と結果を書き出すレポータを作る。
        /// **何を・何を根拠に確かめたのかを残す**（TestReport の説明を参照）。
        /// </summary>
        /// <param name="id">識別子（TC-1.1 など）</param>
        /// <param name="title">何を確かめるテストか</param>
        /// <param name="viewpoint">観点</param>
        /// <param name="basis">根拠（RFC / OIDC の該当箇所）</param>
        /// <returns>TestReport</returns>
        protected TestReport Report(string id, string title, string viewpoint, string basis)
        {
            TestReport report = new TestReport(this.Output, id, title, viewpoint, basis);

            // 以後の応答の形の判定を、このテストの報告に書かせる（#469）。
            ResponseShape.SetCurrent(report);
            return report;
        }

        /// <summary>
        /// テスト対象を返す。対象が起動していなければ、テストを Skip する（#457）。
        /// </summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>TargetInfo</returns>
        /// <remarks>
        /// **クライアントより先に対象の URL・設定を使うテスト**（ブラウザのテスト）のために在る。
        /// **`TestEnv.Target(targetKey).BaseUrl` は、対象の構成ファイルが無いと例外を投げる**ので、
        /// net48 版が無い Linux では、Skip ではなく失敗になっていた（#457 の CI で見つかった）。
        /// </remarks>
        protected TargetInfo ReachableTarget(string targetKey)
        {
            TargetInfo target = TestEnv.Target(targetKey);

            Skip.IfNot(target.IsReachable(), target.UnavailableReason ?? "対象が起動していません。");

            return target;
        }

        /// <summary>
        /// ほかのクラス（`ThrowawayUser`）から、テスト対象のクライアントを作る（`Client` と同じ。#559）。
        /// </summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>IdPClient</returns>
        internal IdPClient ClientFor(string targetKey)
        {
            return this.Client(targetKey);
        }

        /// <summary>
        /// テスト対象のクライアントを返す。
        /// 対象が起動していなければ、テストを Skip する。
        /// </summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>IdPClient</returns>
        protected IdPClient Client(string targetKey)
        {
            TargetInfo target = TestEnv.Target(targetKey);

            Skip.IfNot(target.IsReachable(), target.UnavailableReason ?? "対象が起動していません。");

            // **種データを作らせる**（#264）。**1 度だけ。**
            //   **サインインしないテストが、差し込みのクライアントを使うことがある**ので、
            //   **ここで揃えておく**（サインインは `GET /Account/Login` を通るが、
            //   `Client()` だけでは通らない）。
            target.EnsureSeedData();

            // **どのアプリが応答したのかを残す。**
            // 2 つのターゲットが同じURLで構成されているため、
            // 「どちらを測ったのか」が記録に無いと後から分からない。
            this.Output.WriteLine("対象: " + target.DisplayName + " (" + target.BaseUrl + ")"
                + " / 応答: " + (target.DetectedServer ?? "不明"));

            return new IdPClient(target);
        }

        /// <summary>
        /// サインイン済みのクライアントを返す。
        /// </summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="userName">サインインする利用者（null ならテスト ユーザ）</param>
        /// <returns>IdPClient</returns>
        protected async Task<IdPClient> SignedInClientAsync(string targetKey, string userName = null)
        {
            IdPClient client = this.Client(targetKey);
            await client.SignInAsync(userName);
            return client;
        }
    }
}
