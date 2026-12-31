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
//* クラス名        ：ExceptionSummaryTests
//* クラス日本語名  ：例外を操作ログの 1 行に縮める（Logging.ExceptionSummary）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規作成（#637）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;

using System;
using System.Runtime.CompilerServices;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Diagnostics
{
    /// <summary>
    /// `Logging.ExceptionSummary`（SAML2 の IdP の役の catch が、例外の種類とスタックを操作ログに残すための部品。#637）。
    /// **E2E では、予期しない例外の経路を作れない**ので、ここで形を測る
    /// </summary>
    public class ExceptionSummaryTests
    {
        /// <summary>種類・Message・スタックが入り、改行が無い</summary>
        [Fact]
        [Basis("設計：Logging.ExceptionSummary の remarks / #637")]
        public void 種類とMessageとスタックが1行に入る()
        {
            Exception ex = ExceptionSummaryTests.Thrown(() => ExceptionSummaryTests.ThrowNullReference());

            string summary = Logging.ExceptionSummary(ex);

            Assert.StartsWith("System.NullReferenceException: ", summary);
            Assert.Contains(ex.Message, summary);
            Assert.Contains("[stack: ", summary);
            Assert.Contains(nameof(ExceptionSummaryTests.ThrowNullReference), summary);
            Assert.DoesNotContain("\r", summary);
            Assert.DoesNotContain("\n", summary);
        }

        /// <summary>内側の例外は種類だけを書き、Message は書かない</summary>
        [Fact]
        [Basis("設計：Logging.ExceptionSummary の remarks / #637")]
        public void 内側の例外は種類だけを書く()
        {
            Exception ex = ExceptionSummaryTests.Thrown(() =>
            {
                throw new InvalidOperationException("outer", new FormatException("inner-secret-value"));
            });

            string summary = Logging.ExceptionSummary(ex);

            Assert.StartsWith("System.InvalidOperationException (inner: System.FormatException): outer", summary);
            Assert.DoesNotContain("inner-secret-value", summary);
        }

        /// <summary>Message とスタックは、それぞれの上限で切る</summary>
        [Fact]
        [Basis("設計：Logging.ExceptionSummary の remarks / #637")]
        public void Messageとスタックはそれぞれの上限で切る()
        {
            Exception ex = ExceptionSummaryTests.Thrown(() => ExceptionSummaryTests.Recurse(200, new string('m', 10000)));

            string summary = Logging.ExceptionSummary(ex);

            Assert.DoesNotContain(new string('m', Const.LogDetailMaxLength + 1), summary);
            Assert.True(ex.StackTrace.Length > Logging.ExceptionStackMaxLength, "前提: スタックが上限より長い");

            // 種類・Message・飾りの分を足しても、上限の和を大きく超えない。
            int limit = typeof(ArgumentException).FullName.Length + Const.LogDetailMaxLength + Logging.ExceptionStackMaxLength + 64;
            Assert.True(summary.Length <= limit, "長さ " + summary.Length + " が " + limit + " を超えた");
        }

        /// <summary>null は空文字、投げていない例外（スタックが無い）は stack を付けない</summary>
        [Fact]
        [Basis("設計：Logging.ExceptionSummary の remarks / #637")]
        public void nullは空文字でスタックが無ければ付けない()
        {
            Assert.Equal("", Logging.ExceptionSummary(null));
            Assert.Equal("System.Exception: not thrown", Logging.ExceptionSummary(new Exception("not thrown")));
        }

        /// <summary>投げて捕まえた例外を返す（スタックを持たせる）</summary>
        /// <param name="action">投げる処理</param>
        /// <returns>例外</returns>
        private static Exception Thrown(Action action)
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                return ex;
            }

            throw new InvalidOperationException("前提: 例外が投げられること");
        }

        /// <summary>NullReferenceException を投げる（インライン展開させない。スタックにメソッド名を残す）</summary>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void ThrowNullReference()
        {
            string s = null;
            Console.WriteLine(s.Length);
        }

        /// <summary>深く呼んでから投げる（スタックを長くする）</summary>
        /// <param name="depth">残りの深さ</param>
        /// <param name="message">投げる例外の Message</param>
        private static void Recurse(int depth, string message)
        {
            if (depth == 0)
            {
                throw new ArgumentException(message);
            }

            ExceptionSummaryTests.Recurse(depth - 1, message);
            Console.Write("");
        }
    }
}
