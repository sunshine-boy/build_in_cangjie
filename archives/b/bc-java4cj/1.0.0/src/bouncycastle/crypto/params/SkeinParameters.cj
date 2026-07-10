// SkeinParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.SkeinParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::digests::SkeinDigest
use bouncycastle::crypto::digests::SkeinEngine
use bouncycastle::crypto::macs::SkeinMac
use bouncycastle::util::Integers
use std::collection
use std::io

class SkeinParameters {

    public func getParameters(): Hashtable {
    return parameters
    }

    public func getKey(): Array<Int8> {
    return (parameters[PARAM_TYPE_KEY] as Array<Int8>)
    }

    public func getPersonalisation(): Array<Int8> {
    return (parameters[PARAM_TYPE_PERSONALISATION] as Array<Int8>)
    }

    public func getPublicKey(): Array<Int8> {
    return (parameters[PARAM_TYPE_PUBLIC_KEY] as Array<Int8>)
    }

    public func getKeyIdentifier(): Array<Int8> {
    return (parameters[PARAM_TYPE_KEY_IDENTIFIER] as Array<Int8>)
    }

    public func getNonce(): Array<Int8> {
    return (parameters[PARAM_TYPE_NONCE] as Array<Int8>)
    }

    public func set(type: Int64, value: Array<Int8>): Builder {
    if (value == null)            {
                throw new IllegalArgumentException("Parameter value must not be null.") {
    }
    if ((type != PARAM_TYPE_KEY)                && (type <= PARAM_TYPE_CONFIG || type >= PARAM_TYPE_OUTPUT || type == PARAM_TYPE_MESSAGE))            {
                throw new IllegalArgumentException("Parameter types must be in the range 0,5..47,49..62.") {
    }
    if (type == PARAM_TYPE_CONFIG)            {
                throw new IllegalArgumentException("Parameter type " + PARAM_TYPE_CONFIG
                    + " is reserved for internal use.") {
    }
    this.parameters.put(type, value)
    return this
    }

    public func setKey(key: Array<Int8>): Builder {
    return set(PARAM_TYPE_KEY, key)
    }

    public func setPersonalisation(personalisation: Array<Int8>): Builder {
    return set(PARAM_TYPE_PERSONALISATION, personalisation)
    }

    public func setPublicKey(publicKey: Array<Int8>): Builder {
    return set(PARAM_TYPE_PUBLIC_KEY, publicKey)
    }

    public func setKeyIdentifier(keyIdentifier: Array<Int8>): Builder {
    return set(PARAM_TYPE_KEY_IDENTIFIER, keyIdentifier)
    }

    public func setNonce(nonce: Array<Int8>): Builder {
    return set(PARAM_TYPE_NONCE, nonce)
    }

    public func build(): SkeinParameters {
    return SkeinParameters(parameters)
    }

}