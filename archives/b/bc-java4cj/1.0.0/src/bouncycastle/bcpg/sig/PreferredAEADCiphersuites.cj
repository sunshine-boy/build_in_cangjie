// PreferredAEADCiphersuites.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.PreferredAEADCiphersuites
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use std::collection

class PreferredAEADCiphersuites {

    static public func DEFAULT(): PreferredAEADCiphersuites {
    return new PreferredAEADCiphersuites(false, new Combination[]{AES_128_OCB}
    )
    }

    static public func parseCombinations(data: Array<Int8>): Array<Combination> {
    let algorithms: Array<Combination> = Array<Combination>(data.size / 2)
    for (i in 0..algorithms.size) {
        algorithms[i] = new Combination(                data[i * 2],                data[i * 2 + 1])
    }
    return algorithms
    }

    static public func encodeCombinations(combinations: Array<Combination>): Array<Int8> {
    let encoding: Array<Int8> = Array<Int8>(combinations.size * 2)
    for (i in 0..combinations.size) {
        let combination: Combination = combinations[i]
        encoding[i * 2] = (byte)(combination.getSymmetricAlgorithm() & 0xff)
        encoding[i * 2 + 1] = (byte)(combination.getAeadAlgorithm() & 0xff)
    }
    return encoding
    }

    public func isSupported(combination: Combination): Bool {
    return contains(combination, getAlgorithms())
    }

    static public func contains(combination: Combination, combinations: Array<Combination>): Bool {
    var i = 0
    while (i != combinations.size) {
        let supported: Combination = combinations[i]
        if (supported == combination) {
            return true
        }
        i++
    }
    return false
    }

    public func getRawAlgorithms(): Array<Combination> {
    let copy: Array<Combination> = Array<Combination>(algorithms.size)
    Array::copyOf(algorithms,  algorithms.size)
    return copy
    }

    public func getAlgorithms(): Array<Combination> {
    if (!contains(AES_128_OCB, algorithms))        {
            // AES128 + OCB is MUST implement and implicitly supported
            Combination[] withImplicitOptionAppended = new Combination[algorithms.size + 1];
            System.arraycopy(algorithms, 0, withImplicitOptionAppended, 0, algorithms.size) {
        ;
            withImplicitOptionAppended[algorithms.size] = AES_128_OCB;
            return withImplicitOptionAppended
    }
    return getRawAlgorithms()
    }

    static public func requireEven(encodedCombinations: Array<Int8>): Array<Int8> {
    if (encodedCombinations.size % 2 != 0)        {
            throw new IllegalArgumentException("Even number of bytes expected.") {
    }
    return encodedCombinations
    }

    static public func builder(isCritical: Bool): Builder {
    return Builder(isCritical)
    }

    public func addCombination(symmetricAlgorithmId: Int64, aeadAlgorithmId: Int64): Builder {
    combinations.append(new Combination(symmetricAlgorithmId, aeadAlgorithmId))
    return this
    }

    public func build(): PreferredAEADCiphersuites {
    return new PreferredAEADCiphersuites(isCritical, (Combination[])combinations.toArray(new Combination[0]))
    }

    public func getSymmetricAlgorithm(): Int64 {
    return symmetricAlgorithm
    }

    public func getAeadAlgorithm(): Int64 {
    return aeadAlgorithm
    }

    public func equals(o: Any): Bool {
    if (o == null) {
        return false
    }
    if (this == o) {
        return true
    }
    if (!(o instanceof Combination)) {
        return false
    }
    let other: Combination = (o as Combination)
    return getSymmetricAlgorithm() == other.getSymmetricAlgorithm()                && getAeadAlgorithm() == other.getAeadAlgorithm()
    }

    public func hashCode(): Int64 {
    return 13 * getSymmetricAlgorithm() + 17 * getAeadAlgorithm()
    }

}