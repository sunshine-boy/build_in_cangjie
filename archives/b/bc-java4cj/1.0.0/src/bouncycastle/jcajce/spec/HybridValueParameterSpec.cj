// HybridValueParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.HybridValueParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use javax::security::auth::Destroyable
use std::security

class HybridValueParameterSpec {

    public func isPrependedT(): Bool {
    return doPrepend
    }

    public func getT(): Array<Int8> {
    let tVal: Array<Int8> = t
    checkDestroyed()
    return tVal
    }

    public func getBaseParameterSpec(): AlgorithmParameterSpec {
    let rv: AlgorithmParameterSpec = this.baseSpec
    checkDestroyed()
    return rv
    }

    public func isDestroyed(): Bool {
    return this.hasBeenDestroyed.get()
    }

    public func destroy() {
    if (!hasBeenDestroyed.getAndSet(true))        {
            Arrays.clear(t) {
        ;
            this.t = null;
            this.baseSpec = null
    }
    }

    public func checkDestroyed() {
    if (isDestroyed())        {
            throw new IllegalStateException("spec has been destroyed") {
    }
    }

    public func set(value: Bool) {
    this.value = value
    }

    public func getAndSet(value: Bool): Bool {
    let tmp: Bool = this.value
    this.value = value
    return tmp
    }

    public func get(): Bool {
    return this.value
    }

}