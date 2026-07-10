// SecretWithEncapsulationImpl.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.util.SecretWithEncapsulationImpl
// 模块: bouncycastle::pqc::crypto::util

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::util::Arrays
use javax::security::auth::DestroyFailedException

class SecretWithEncapsulationImpl {

    public func getSecret(): Array<Int8> {
    let clone: Array<Int8> = Arrays.clone(sessionKey)
    checkDestroyed()
    return clone
    }

    public func getEncapsulation(): Array<Int8> {
    let clone: Array<Int8> = Arrays.clone(cipher_text)
    checkDestroyed()
    return clone
    }

    public func destroy() {
    if (!hasBeenDestroyed.getAndSet(true))        {
            Arrays.clear(sessionKey);
            Arrays.clear(cipher_text) {
    }
    }

    public func isDestroyed(): Bool {
    return hasBeenDestroyed.get()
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