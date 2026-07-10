// Secret.cj — 自动翻译
// 源: org.bouncycastle.mls.crypto.Secret
// 模块: bouncycastle::mls::crypto

use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::util::Arrays
use std::io

class Secret {

    static public func zero(suite: MlsCipherSuite): Secret {
    return new Secret(new byte[suite.getKDF().getHashLength()])
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let secret: Secret = (o as Secret)
    if (value == null || secret.value == null)        {
            return value == secret.value && Arrays.areEqual(parents, secret.parents) {
    }
    return Arrays.constantTimeAreEqual(value, secret.value) && Arrays.areEqual(parents, secret.parents)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(value)
    }

    public func value(): Array<Int8> {
    return value
    }

    public func isConsumed(): Bool {
    return value == null && parents == null
    }

    public func consume() {
    if (isConsumed()) {
        return
    }
    // Zeroize this secret
    is secret        value.fill((byte)0)
    value = null
    // Consume any linked parents
    d parents        if (parents != null)        {
            for (Secret parent : parents)
            {
                parent.consume();
            }
            parents = null;
        }
    }

    static public func extract(suite: MlsCipherSuite, salt: Secret, ikm: Secret): Secret {
    let prk: Array<Int8> = suite.getKDF().extract(salt.value(), ikm.value())
    return new Secret(prk, new Secret[]{salt, ikm}
    )
    }

    public func expand(suite: MlsCipherSuite, label: String, length: Int64): Secret {
    let labelData: Array<Int8> = label.getBytes(StandardCharsets.UTF_8)
    let derivedSecret: Array<Int8> = suite.getKDF().expand(value, labelData, length)
    return new Secret(derivedSecret, new Secret[]{this}
    )
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(length)
    stream.writeOpaque(label)
    stream.writeOpaque(context)
    }

    public func expandWithLabel(suite: MlsCipherSuite, label: String, context: Array<Int8>, length: Int64): Secret {
    let kdfLabelStr: KDFLabel = new KDFLabel((short)length, label, context)
    let kdfLabel: Array<Int8> = MLSOutputStream.encode(kdfLabelStr)
    let derivedSecret: Array<Int8> = suite.getKDF().expand(value, kdfLabel, length)
    return new Secret(derivedSecret, new Secret[]{this}
    )
    }

    public func deriveSecret(suite: MlsCipherSuite, label: String): Secret {
    return expandWithLabel(suite, label, new byte[]{}
    , suite.getKDF().getHashLength())
    }

    public func deriveTreeSecret(suite: MlsCipherSuite, label: String, generation: Int64, length: Int64): Secret {
    return expandWithLabel(suite, label, MLSOutputStream.encode(generation), length)
    }

}