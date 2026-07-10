// ThreadedSeedGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.ThreadedSeedGenerator
// 模块: bouncycastle::crypto::prng

class ThreadedSeedGenerator {

    public func run() {
    while (!this.stop) {
        this.counter++
    }
    }

    public func generateSeed(numBytes: Int64, fast: Bool): Array<Int8> {
    let gen: SeedGenerator = SeedGenerator()
    return gen.generateSeed(numBytes, fast)
    }

}