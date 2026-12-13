/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.crypto2.rng;

import juptune.crypto2.openssl.binding : RAND_bytes, RAND_priv_bytes;

/++
 + Fills the provided buffer with random bytes in a cryptographically uniform way.
 +
 + Once this function returns, all of the bytes inside of `buffer` will have been changed.
 +
 + Params:
 +  buffer          = The buffer to fill up with random values.
 +  usePrivateSeed  = If true, a seed that should only be used for "private" values is used. 
 +                    If false, a seed that should only be used for "public" values is used.
 + ++/
void cryptoFillBuffer(scope ubyte[] buffer, bool usePrivateSeed) @trusted @nogc nothrow
in(buffer.length > 0, "bug: buffer cannot be empty")
in(buffer.length <= int.max, "bug: buffer's length must fit within a signed 32-bit int (crypto library limitation)")
{
    scope randFunc = (usePrivateSeed) ? &RAND_priv_bytes : &RAND_bytes;
    auto result = randFunc(buffer.ptr, cast(int)buffer.length);
    assert(result == 1, "OpenSSL failed to source enough entropy... can this ever actually happen on a desktop/server?"); // @suppress(dscanner.style.long_line)
}
///
unittest
{
    ubyte[32] buffer;
    cryptoFillBuffer(buffer[], usePrivateSeed: false);
}

/++
 + Fills the provided buffer with random characters of the provided alphabet, in a cryptographically uniform way.
 +
 + Once this function returns, all of the bytes inside of `buffer` will have been changed.
 +
 + Notes:
 +  I'm not in any way formally educated in cryptography, and I'm mathematically challenged at the best of times.
 +
 +  Alphabets will almost always be statically known, hence why it's provided as a compile time parameter - this also
 +  allows the compiler to optimise this function better since it'll be able to produce optimised division instructions.
 +
 + Params:
 +  alphabet        = The alphabet to draw from.
 +  buffer          = The buffer to fill up with random values from `alphabet`.
 +  usePrivateSeed  = If true, a seed that should only be used for "private" values is used. 
 +                    If false, a seed that should only be used for "public" values is used.
 + ++/
void cryptoFillBufferFromAlphabet(const(ubyte)[] alphabet)(
    scope ubyte[] buffer, 
    bool usePrivateSeed
) @trusted @nogc nothrow
in(alphabet.length > 1, "bug: alphabet must have at least 2 entries")
in(alphabet.length <= 256, "bug: alphabet must have at most 256 entries")
in(buffer.length > 0, "bug: buffer cannot be empty")
in(buffer.length <= int.max, "bug: buffer's length must fit within a signed 32-bit int (crypto library limitation)")
{
    /** Dear future self:
        To avoid modulo bias we're going to use rejection sampling.

        Imagine if our range was [0, 3), and our alphabet length was 2:
            0 % 2 = 0
            1 % 2 = 1
            2 % 2 = 0

        We can see that `0` has a higher chance of being selected than 1, which is a natural
        consequence of the upper bound not being evenly divisible by the alphabet length.

        So instead, if we take the result of: upper_bound % alphabet.length == 3 % 2 == 1

        And then use that as the minimum of our range so we now use [1, 3):
            1 % 2 = 1
            2 % 2 = 0

        We now have uniformity.

        (I think... I've spent the last hour reading cryptography posts about this subject and my brain still doesn't fully compute it lmao)

        Now apply the above but the range starts at [0, 256) since we're working with ubyte.max at most.

        Lots of love,
            Your past self who'll forget all of this after a week.
            xoxoxo
     */

    enum remainderUsedAsLowerBound = 256 % alphabet.length;

    // (I'm not 100% sure how expensive this function is to call each time, so we'll call it once for the entire
    //  buffer, then individual only for when we have to reject samples)
    scope randFunc = (usePrivateSeed) ? &RAND_priv_bytes : &RAND_bytes;
    auto result = randFunc(buffer.ptr, cast(int)buffer.length);
    assert(result == 1, "OpenSSL failed to source enough entropy... can this ever actually happen on a desktop/server?"); // @suppress(dscanner.style.long_line)

    foreach(ref bufferByte; buffer)
    {
        static if(remainderUsedAsLowerBound == 0)
        {
            // Slow path, the index is not in the right range, so we'll have to roll the dice again
            while(bufferByte < remainderUsedAsLowerBound)
            {
                result = randFunc(&bufferByte, 1);
                assert(result == 1, "OpenSSL failed to source enough entropy... can this ever actually happen on a desktop/server?"); // @suppress(dscanner.style.long_line)
            }
        }

        const index = bufferByte % alphabet.length;
        bufferByte = alphabet[index];
    }
}
///
unittest
{
    import std.algorithm : all;

    ubyte[32] buffer;
    cryptoFillBufferFromAlphabet!(cast(ubyte[])"abc")(buffer[], usePrivateSeed: false);
    assert(buffer[].all!(b => b == 'a' || b == 'b' || b == 'c'));
}

private enum UniformMaxOf(IntT) = (is(IntT == ulong)) ? ulong.max - 1 : IntT.max;

/++
 + Produces a random number that's cryptographically uniform.
 +
 + Notes:
 +  I'm not in any way formally educated in cryptography, and I'm mathematically challenged at the best of times.
 +
 +  Due to an implementation limitation `ulong.max` cannot be used as the upper value - use `ulong.max - 1` instead.
 +  I _think_ this effectively means that the max amount of entropy is 63-bits, since the LSB will always be 0 when generating ulongs.
 +
 +  Due to it completely messing my head over only unsigned number types are supported for now.
 +
 + Params:
 +  upper           = The upper bound of the value to generate, inclusive.
 +  usePrivateSeed  = If true, a seed that should only be used for "private" values is used. 
 +                    If false, a seed that should only be used for "public" values is used.
 +
 + Returns:
 +  A randomly generated number.
 + ++/
IntT cryptoUniform(IntT)(
    IntT upper = UniformMaxOf!IntT, 
    bool usePrivateSeed = false
) @trusted @nogc nothrow
if(__traits(isUnsigned, IntT))
in(upper > IntT.min, "bug: upper must be > IntT.min")
in(!is(IntT == ulong) || upper < ulong.max, "limitation: upper cannot be ulong.max")
{
    const ulong fixedUpper                = cast(ulong)upper + 1;                         // [0, upper], as opposed to [0, upper)
    const ulong remainderUsedAsLowerBound = ((ulong.max + 1) - fixedUpper) % fixedUpper;  // [remainder, upper]
    
    scope randFunc = (usePrivateSeed) ? &RAND_priv_bytes : &RAND_bytes;

    ubyte[ulong.sizeof] buffer;
    while(true)
    {
        const result = randFunc(buffer.ptr, cast(int)buffer.length);
        assert(result == 1, "OpenSSL failed to source enough entropy... can this ever actually happen on a desktop/server?"); // @suppress(dscanner.style.long_line)

        const asUlong = *cast(ulong*)buffer.ptr;
        if(asUlong >= remainderUsedAsLowerBound)
            return cast(IntT)(asUlong % fixedUpper);
    }
}
///
unittest
{
    cryptoUniform!ubyte();
    cryptoUniform!ushort();
    cryptoUniform!uint();
    cryptoUniform!ulong();
}