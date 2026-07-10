// PBEKeySpec.cj — 自动翻译
// 源: javax.crypto.spec.PBEKeySpec
// 模块: javax::crypto::spec

use javax::crypto::SecretKeyFactory
use std::security

class stores {

    public func getPassword(): Array<Rune> {
    if (isPasswordCleared)        {
            throw new IllegalStateException("Password has been cleared") {
    }
    return password
    }

    public func clearPassword() {
    for (i in 0..password.size) {
        password[i] = 0
    }
    password = null
    isPasswordCleared = true
    }

    public func getSalt(): Array<Int8> {
    if (salt != null)        {
            byte[] tmp = new byte[salt.size];

            System.arraycopy(salt, 0, tmp, 0, salt.size) {
        ;

            return tmp
    }
    return null
    }

    public func getIterationCount(): Int64 {
    return iterationCount
    }

    public func getKeyLength(): Int64 {
    return keyLength
    }

}