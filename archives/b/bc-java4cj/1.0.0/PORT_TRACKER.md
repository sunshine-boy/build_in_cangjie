# 移植进度追踪: bc-java4cj

**总进度**: 0/22 类已完成 (0%)

## 待办清单

| 状态 | 类名 | Java 源文件 | Cangjie 模块 | Cangjie 文件 |
|------|------|-------------|--------------|--------------|
| ⬜ | CRMFRequest | CRMFRequest.java | bouncycastle::crmf::CRMFRequest | bouncycastle/crmf/CRMFRequest.cj |
| ⬜ | ASN1OctetString | ASN1OctetString.java | bouncycastle::asn1::ASN1OctetString | bouncycastle/asn1/ASN1OctetString.cj |
| ⬜ | ASN1Integer | ASN1Integer.java | bouncycastle::asn1::ASN1Integer | bouncycastle/asn1/ASN1Integer.cj |
| ⬜ | CMPCertificate | CMPCertificate.java | bouncycastle::cmp::CMPCertificate | bouncycastle/cmp/CMPCertificate.cj |
| ⬜ | Digest | Digest.java | bouncycastle::crypto::Digest | bouncycastle/crypto/Digest.cj |
| ⬜ | AESEngine | AESEngine.java | bouncycastle::crypto::engines::AESEngine | bouncycastle/crypto/engines/AESEngine.cj |
| ⬜ | SHA256Digest | SHA256Digest.java | bouncycastle::crypto::digests::SHA256Digest | bouncycastle/crypto/digests/SHA256Digest.cj |
| ⬜ | SHA512Digest | SHA512Digest.java | bouncycastle::crypto::digests::SHA512Digest | bouncycastle/crypto/digests/SHA512Digest.cj |
| ⬜ | ECNamedCurveTable | ECNamedCurveTable.java | bouncycastle::jce::ECNamedCurveTable | bouncycastle/jce/ECNamedCurveTable.cj |
| ⬜ | Arrays | Arrays.java | bouncycastle::util::Arrays | bouncycastle/util/Arrays.cj |
| ⬜ | PKIXCertPathBuilder | PKIXCertPathBuilder.java | bouncycastle::pkix::PKIXCertPathBuilder | bouncycastle/pkix/PKIXCertPathBuilder.cj |
| ⬜ | SP800SecureRandom | SP800SecureRandom.java | bouncycastle::prng::SP800SecureRandom | bouncycastle/prng/SP800SecureRandom.cj |
| ⬜ | BNMath | BNMath.java | bouncycastle::math::BNMath | bouncycastle/math/BNMath.cj |
| ⬜ | TlsUtils | TlsUtils.java | bouncycastle::tls::TlsUtils | bouncycastle/tls/TlsUtils.cj |
| ⬜ | CMSSignedData | CMSSignedData.java | bouncycastle::cms::CMSSignedData | bouncycastle/cms/CMSSignedData.cj |
| ⬜ | DVCSRequest | DVCSRequest.java | bouncycastle::dvcs::DVCSRequest | bouncycastle/dvcs/DVCSRequest.cj |
| ⬜ | KyberEngine | KyberEngine.java | bouncycastle::pqc::crystals::KyberEngine | bouncycastle/pqc/crystals/KyberEngine.cj |
| ⬜ | X509CertificateHolder | X509CertificateHolder.java | bouncycastle::cert::X509CertificateHolder | bouncycastle/cert/X509CertificateHolder.cj |
| ⬜ | ESTRequest | ESTRequest.java | bouncycastle::est::ESTRequest | bouncycastle/est/ESTRequest.cj |
| ⬜ | PEMReader | PEMReader.java | bouncycastle::openssl::PEMReader | bouncycastle/openssl/PEMReader.cj |
| ⬜ | PGPPublicKey | PGPPublicKey.java | bouncycastle::pgp::PGPPublicKey | bouncycastle/pgp/PGPPublicKey.cj |
| ⬜ | ContentSigner | ContentSigner.java | bouncycastle::operator::ContentSigner | bouncycastle/operator/ContentSigner.cj |

---
## 使用说明

- ✅ = 已完成 (status: done)
- ⬜ = 待移植 (status: scaffold)
- 通过 `cjc-run.py verify-build bc-java4cj` 自动检查进度
- 手动更新: 修改 G5_MAPPING.md 中对应条目的 status 字段