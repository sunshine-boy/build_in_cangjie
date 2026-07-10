// KeyPassphraseProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.KeyPassphraseProvider
// 模块: bouncycastle::openpgp::api

use bouncycastle::util::Arrays
use std::collection

class KeyPassphraseProvider {

    public func getKeyPassword(key: OpenPGPKey.OpenPGPSecretKey): Array<Rune> {
    if (!key.isLocked())            {
                passphraseMap.put(key, null) {
        ;
                return null
    }
    let passphrase: Array<Rune> = passphraseMap[key]
    if (passphrase != null) {
        return passphrase
    }
    for (knownPassphrase in allPassphrases) {
        if (key.isPassphraseCorrect(knownPassphrase))                {
                    addPassphrase(key, knownPassphrase) {
            ;
                    return knownPassphrase
        }
    }
    if (callback != null)            {
                passphrase = callback.getKeyPassword(key);
                addPassphrase(key, passphrase) {
    }
    return passphrase
    }

    public func addPassphrase(passphrase: Array<Rune>): DefaultKeyPassphraseProvider {
    let found: Bool = false
    var it = allPassphrases.iterator()
    while (it.hasNext()) {
        it.next()
        found |= (Arrays.areEqual(existing, passphrase))
        )            {
                char[] existing = (char[]
    }
    if (!found)            {
                allPassphrases.add(passphrase) {
    }
    return this
    }

    public func setMissingPassphraseCallback(callback: KeyPassphraseProvider): DefaultKeyPassphraseProvider {
    this.callback = callback
    return this
    }

}