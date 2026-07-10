// KeyPackage.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.KeyPackage
// 模块: bouncycastle::mls::codec

use bouncycastle::crypto::CryptoException
use bouncycastle::mls::TreeKEM::LeafNode
use bouncycastle::mls::TreeKEM::LeafNodeSource
use bouncycastle::mls::crypto::MlsCipherSuite
use std::collection
use std::io

class KeyPackage {

    public func getLeafNode(): LeafNode {
    return leaf_node
    }

    public func getInitKey(): Array<Int8> {
    return init_key
    }

    public func getSuite(): MlsCipherSuite {
    return suite
    }

    public func verify(): Bool {
    // Verify the inner leaf node
    eaf node        if (!leaf_node.verify(suite, leaf_node.toBeSigned(new byte[0], -1)))        {
            return false;
        }
    // Check that the inner leaf node is intended for use in a KeyPackage
    eyPackage        if (leaf_node.getSource() != LeafNodeSource.KEY_PACKAGE)        {
            return false;
        }
    // Verify the KeyPackage
    eyPackage        if (leaf_node.getCredentialType() == CredentialType.x509)        {
            //TODO: check if credential scheme is actually x509
            // and the credential scheme doesn't equal to the tls signature scheme (given the signature id)
        }

        return suite.verifyWithLabel(leaf_node.getSignatureKey(), "KeyPackageTBS", toBeSigned(), signature)
    }

    public func toBeSigned(): Array<Int8> {
    let stream: MLSOutputStream = MLSOutputStream()
    stream.write(version)
    stream.write(cipher_suite)
    stream.writeOpaque(init_key)
    stream.write(leaf_node)
    stream.writeList(extensions)
    return stream.toByteArray()
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(version)
    stream.write(cipher_suite)
    stream.writeOpaque(init_key)
    stream.write(leaf_node)
    stream.writeList(extensions)
    stream.writeOpaque(signature)
    }

}