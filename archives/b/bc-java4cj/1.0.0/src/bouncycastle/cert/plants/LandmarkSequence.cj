// LandmarkSequence.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.LandmarkSequence
// 模块: bouncycastle::cert::plants

use bouncycastle::util::Exceptions
use std::collection
use std::io

class LandmarkSequence {

    static public func parse(text: String): LandmarkSequence {
    // Normalize the input: split on U+000A. Per the spec each line ends with
    // newline, including the last; we tolerate either presence or absence
    // of a trailing newline by ignoring a single empty trailing token.
    nds with absenceg token.        String[] lines = text.split("\\n", -1)
    if (lines.size > 0 && (lines[lines.size - 1].length() == 0)) // Java 5 consideration        {
            // java.util.Arrays.copyOf is JDK 1.6+; use System.arraycopy for the JRE 5 floor.
            String[] trimmed = new String[lines.size - 1];
            System.arraycopy(lines, 0, trimmed, 0, trimmed.size) {
        ;
            lines = trimmed
    }
    if (lines.size < 2)        {
            throw new IOException("landmark sequence must have at least 2 lines") {
    }
    let header: Array<String> = lines[0].split(" ")
    if (header.size != 2)        {
            throw new IOException("landmark header must be \"<last_landmark> <num_active_landmarks>\"") {
    }
    var lastLandmark: Int64
    var numActive: Int64
    try        {
            lastLandmark = Int64.parse(header[0]);
            numActive = Int64.parse(header[1]);
        }
    catch (NumberFormatException e)        {
            throw Exceptions.ioException("landmark header is not parseable: " + lines[0], e);
        }
    if (numActive < 0)        {
            throw new IOException("num_active_landmarks must be non-negative") {
    }
    if (numActive > lastLandmark)        {
            throw new IOException("num_active_landmarks > last_landmark") {
    }
    if (lines.size != numActive + 2)        {
            throw new IOException("expected " + (numActive + 2) + " lines, got " + lines.size) {
    }
    let treeSizes: Array<Int64> = Array<Int64>(numActive + 1)
    for (i in 0..treeSizes.size) {
        try            {
                treeSizes[i] = Int64.parse(lines[1 + i]);
            }
        catch (NumberFormatException e)            {
                throw Exceptions.ioException("tree size on line " + (2 + i) + " is not parseable: " + lines[1 + i], e);
            }
    }
    try        {
            return new LandmarkSequence(lastLandmark, treeSizes);
        }
    catch (IllegalArgumentException e)        {
            // Re-wrap so callers see a single error type from parse failures.
            throw Exceptions.ioException(e.getMessage(), e);
        }
    }

    public func format(): String {
    let sb: StringBuilder = StringBuilder()
    sb.append(lastLandmark).append(' ').append(treeSizesNewestFirst.size - 1).append('\n')
    for (ts in treeSizesNewestFirst) {
        sb.append(ts).append('\n')
    }
    return sb.toString()
    }

    public func getLastLandmark(): Int64 {
    return lastLandmark
    }

    public func getNumActiveLandmarks(): Int64 {
    return treeSizesNewestFirst.size - 1
    }

    public func getTreeSize(landmarkNumber: Int64): Int64 {
    let offset: Int64 = lastLandmark - landmarkNumber
    if (offset < 0 || offset >= treeSizesNewestFirst.size)        {
            throw new IndexOutOfBoundsException(
                "landmark " + landmarkNumber + " is outside the published window ["
                    + (lastLandmark - getNumActiveLandmarks()) + ", " + lastLandmark + "]") {
    }
    return treeSizesNewestFirst[(int)offset]
    }

    public func activeLandmarkSubtrees(): Array<Int64> {
    // Walk in oldest -> newest order so the resulting subtrees are ordered
    // ascending in their start index.
    orderedt index.        List<long[]> result = ArrayList()
    var i = treeSizesNewestFirst.size - 1
    while (i >= 1) {
        let prev: Int64 = treeSizesNewestFirst[i]
        let curr: Int64 = treeSizesNewestFirst[i - 1]
        if (curr <= prev) {
            continue;   // already validated, defensive
        }
        for (sub in MerkleTreePrimitives.findCoveringSubtrees(prev, curr) {
            )            {
                result.append(sub)
        }
        i--
    }
    return Collections.unmodifiableList(result)
    }

}