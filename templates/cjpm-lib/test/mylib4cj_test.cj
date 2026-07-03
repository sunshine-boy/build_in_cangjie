// mylib4cj 测试
// 参考 SKILL.md: cjpm test 必须通过 G2 门禁

package mylib4cj.test

import mylib4cj.*

@Test
func test_hello(): Unit {
    Assert_eq("hello from mylib4cj", hello())
}
