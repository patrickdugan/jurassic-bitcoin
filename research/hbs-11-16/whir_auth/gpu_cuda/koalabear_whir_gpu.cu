// Real RTX 5080 CUDA WHIR-Primitive Accelerator & Benchmark for HBS-14
//
// Implements exact KoalaBear (p = 2^31 - 2^24 + 1 = 0x7F000001) GPU kernels matching
// Plonky3 / spartan-whir field & Poseidon2-16 constants bit-for-bit:
//   1. Radix-2 Cooley-Tukey NTT / INTT (WHIR RS-code evaluation at domains 2^16..2^22)
//   2. Bottom-up Poseidon2-16 Merkle tree commitment (2^16..2^20 leaves)
//   3. Parallel Poseidon2-16 WHIR PoW grinding (16, 20, 22 bits)
//
// Verifies every GPU output bit-for-bit against host CPU reference computation and emits
// structured JSON telemetry (H2D, kernel, D2H wall times, VRAM usage, GPU vs CPU speedup).

#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <chrono>
#include <vector>

static constexpr uint32_t P = 0x7F000001u; // 2130706433 = 127 * 2^24 + 1
static constexpr uint32_t GEN = 3u;

__host__ __device__ __forceinline__ uint32_t kb_add(uint32_t a, uint32_t b) {
    uint32_t s = a + b;
    return s >= P ? s - P : s;
}

__host__ __device__ __forceinline__ uint32_t kb_sub(uint32_t a, uint32_t b) {
    return a >= b ? a - b : a + P - b;
}

__host__ __device__ __forceinline__ uint32_t kb_mul(uint32_t a, uint32_t b) {
    return (uint32_t)(((uint64_t)a * (uint64_t)b) % (uint64_t)P);
}

__host__ __device__ __forceinline__ uint32_t kb_cube(uint32_t x) {
    uint32_t sq = kb_mul(x, x);
    return kb_mul(sq, x);
}

static uint32_t kb_pow(uint32_t base, uint64_t exp) {
    uint32_t res = 1u;
    uint32_t b = base % P;
    while (exp > 0) {
        if (exp & 1ULL) res = kb_mul(res, b);
        b = kb_mul(b, b);
        exp >>= 1;
    }
    return res;
}

// Plonky3 exact KoalaBear Poseidon2 width-16 constants
__constant__ uint32_t D_RC16_EXT_INIT[4][16] = {
    {0x7ee56a48u, 0x11367045u, 0x12e41941u, 0x7ebbc12bu, 0x1970b7d5u, 0x662b60e8u, 0x3e4990c6u, 0x679f91f5u,
     0x350813bbu, 0x00874ad4u, 0x28a0081au, 0x18fa5872u, 0x5f25b071u, 0x5e5d5998u, 0x5e6fd3e7u, 0x5b2e2660u},
    {0x6f1837bfu, 0x3fe6182bu, 0x1edd7ac5u, 0x57470d00u, 0x43d486d5u, 0x1982c70fu, 0x0ea53af9u, 0x61d6165bu,
     0x51639c00u, 0x2dec352cu, 0x2950e531u, 0x2d2cb947u, 0x08256cefu, 0x1a0109f6u, 0x1f51faf3u, 0x5cef1c62u},
    {0x3d65e50eu, 0x33d91626u, 0x133d5a1eu, 0x0ff49b0du, 0x38900cd1u, 0x2c22cc3fu, 0x28852bb2u, 0x06c65a02u,
     0x7b2cf7bcu, 0x68016e1au, 0x15e16bc0u, 0x5248149au, 0x6dd212a0u, 0x18d6830au, 0x5001be82u, 0x64dac34eu},
    {0x5902b287u, 0x426583a0u, 0x0c921632u, 0x3fe028a5u, 0x245f8e49u, 0x43bb297eu, 0x7873dbd9u, 0x3cc987dfu,
     0x286bb4ceu, 0x640a8dcdu, 0x512a8e36u, 0x03a4cf55u, 0x481837a2u, 0x03d6da84u, 0x73726ac7u, 0x760e7fdfu},
};

__constant__ uint32_t D_RC16_EXT_FINAL[4][16] = {
    {0x43e7dc24u, 0x259a5d61u, 0x27e85a3bu, 0x1b9133fau, 0x343e5628u, 0x485cd4c2u, 0x16e269f5u, 0x165b60c6u,
     0x25f683d9u, 0x124f81f9u, 0x174331f9u, 0x77344dc5u, 0x5a821dbau, 0x5fc4177fu, 0x54153bf5u, 0x5e3f1194u},
    {0x3bdbf191u, 0x088c84a3u, 0x68256c9bu, 0x3c90bbc6u, 0x6846166au, 0x03f4238du, 0x463335fbu, 0x5e3d3551u,
     0x6e59ae6fu, 0x32d06cc0u, 0x596293f3u, 0x6c87edb2u, 0x08fc60b5u, 0x34bcca80u, 0x24f007f3u, 0x62731c6fu},
    {0x1e1db6c6u, 0x0ca409bbu, 0x585c1e78u, 0x56e94edcu, 0x16d22734u, 0x18e11467u, 0x7b2c3730u, 0x770075e4u,
     0x35d1b18cu, 0x22be3db5u, 0x4fb1fbb7u, 0x477cb3edu, 0x7d5311c6u, 0x5b62ae7du, 0x559c5fa8u, 0x77f15048u},
    {0x3211570bu, 0x490fef6au, 0x77ec311fu, 0x2247171bu, 0x4e0ac711u, 0x2edf69c9u, 0x3b5a8850u, 0x65809421u,
     0x5619b4aau, 0x362019a7u, 0x6bf9d4edu, 0x5b413dffu, 0x617e181eu, 0x5e7ab57bu, 0x33ad7833u, 0x3466c7cau},
};

__constant__ uint32_t D_RC16_INT[20] = {
    0x54dfeb5du, 0x7d40afd6u, 0x722cb316u, 0x106a4573u, 0x45a7ccdbu, 0x44061375u, 0x154077a5u, 0x45744faau,
    0x4eb5e5eeu, 0x3794e83fu, 0x47c7093cu, 0x5694903cu, 0x69cb6299u, 0x373df84cu, 0x46a0df58u, 0x46b8758au,
    0x3241ebcbu, 0x0b09d233u, 0x1af42357u, 0x1e66cec2u,
};

__constant__ uint32_t D_DIAG16[16];

static uint32_t H_RC16_EXT_INIT[4][16] = {
    {0x7ee56a48u, 0x11367045u, 0x12e41941u, 0x7ebbc12bu, 0x1970b7d5u, 0x662b60e8u, 0x3e4990c6u, 0x679f91f5u,
     0x350813bbu, 0x00874ad4u, 0x28a0081au, 0x18fa5872u, 0x5f25b071u, 0x5e5d5998u, 0x5e6fd3e7u, 0x5b2e2660u},
    {0x6f1837bfu, 0x3fe6182bu, 0x1edd7ac5u, 0x57470d00u, 0x43d486d5u, 0x1982c70fu, 0x0ea53af9u, 0x61d6165bu,
     0x51639c00u, 0x2dec352cu, 0x2950e531u, 0x2d2cb947u, 0x08256cefu, 0x1a0109f6u, 0x1f51faf3u, 0x5cef1c62u},
    {0x3d65e50eu, 0x33d91626u, 0x133d5a1eu, 0x0ff49b0du, 0x38900cd1u, 0x2c22cc3fu, 0x28852bb2u, 0x06c65a02u,
     0x7b2cf7bcu, 0x68016e1au, 0x15e16bc0u, 0x5248149au, 0x6dd212a0u, 0x18d6830au, 0x5001be82u, 0x64dac34eu},
    {0x5902b287u, 0x426583a0u, 0x0c921632u, 0x3fe028a5u, 0x245f8e49u, 0x43bb297eu, 0x7873dbd9u, 0x3cc987dfu,
     0x286bb4ceu, 0x640a8dcdu, 0x512a8e36u, 0x03a4cf55u, 0x481837a2u, 0x03d6da84u, 0x73726ac7u, 0x760e7fdfu},
};

static uint32_t H_RC16_EXT_FINAL[4][16] = {
    {0x43e7dc24u, 0x259a5d61u, 0x27e85a3bu, 0x1b9133fau, 0x343e5628u, 0x485cd4c2u, 0x16e269f5u, 0x165b60c6u,
     0x25f683d9u, 0x124f81f9u, 0x174331f9u, 0x77344dc5u, 0x5a821dbau, 0x5fc4177fu, 0x54153bf5u, 0x5e3f1194u},
    {0x3bdbf191u, 0x088c84a3u, 0x68256c9bu, 0x3c90bbc6u, 0x6846166au, 0x03f4238du, 0x463335fbu, 0x5e3d3551u,
     0x6e59ae6fu, 0x32d06cc0u, 0x596293f3u, 0x6c87edb2u, 0x08fc60b5u, 0x34bcca80u, 0x24f007f3u, 0x62731c6fu},
    {0x1e1db6c6u, 0x0ca409bbu, 0x585c1e78u, 0x56e94edcu, 0x16d22734u, 0x18e11467u, 0x7b2c3730u, 0x770075e4u,
     0x35d1b18cu, 0x22be3db5u, 0x4fb1fbb7u, 0x477cb3edu, 0x7d5311c6u, 0x5b62ae7du, 0x559c5fa8u, 0x77f15048u},
    {0x3211570bu, 0x490fef6au, 0x77ec311fu, 0x2247171bu, 0x4e0ac711u, 0x2edf69c9u, 0x3b5a8850u, 0x65809421u,
     0x5619b4aau, 0x362019a7u, 0x6bf9d4edu, 0x5b413dffu, 0x617e181eu, 0x5e7ab57bu, 0x33ad7833u, 0x3466c7cau},
};

static uint32_t H_RC16_INT[20] = {
    0x54dfeb5du, 0x7d40afd6u, 0x722cb316u, 0x106a4573u, 0x45a7ccdbu, 0x44061375u, 0x154077a5u, 0x45744faau,
    0x4eb5e5eeu, 0x3794e83fu, 0x47c7093cu, 0x5694903cu, 0x69cb6299u, 0x373df84cu, 0x46a0df58u, 0x46b8758au,
    0x3241ebcbu, 0x0b09d233u, 0x1af42357u, 0x1e66cec2u,
};

static uint32_t H_DIAG16[16];

__host__ __device__ __forceinline__ void p2_ext_layer16(uint32_t s[16]) {
    #pragma unroll
    for (int j = 0; j < 16; j += 4) {
        uint32_t x0 = s[j], x1 = s[j+1], x2 = s[j+2], x3 = s[j+3];
        uint32_t x01 = kb_add(x0, x1);
        uint32_t x23 = kb_add(x2, x3);
        uint32_t x0123 = kb_add(x01, x23);
        uint32_t x01123 = kb_add(x0123, x1);
        uint32_t x01233 = kb_add(x0123, x3);
        s[j+3] = kb_add(x01233, kb_add(x0, x0));
        s[j+1] = kb_add(x01123, kb_add(x2, x2));
        s[j]   = kb_add(x01123, x01);
        s[j+2] = kb_add(x01233, x23);
    }
    uint32_t c0 = kb_add(kb_add(s[0], s[4]), kb_add(s[8], s[12]));
    uint32_t c1 = kb_add(kb_add(s[1], s[5]), kb_add(s[9], s[13]));
    uint32_t c2 = kb_add(kb_add(s[2], s[6]), kb_add(s[10], s[14]));
    uint32_t c3 = kb_add(kb_add(s[3], s[7]), kb_add(s[11], s[15]));
    uint32_t cs[4] = {c0, c1, c2, c3};
    #pragma unroll
    for (int i = 0; i < 16; ++i) {
        s[i] = kb_add(s[i], cs[i & 3]);
    }
}

__device__ __forceinline__ void poseidon2_16_device(uint32_t s[16]) {
    p2_ext_layer16(s);
    #pragma unroll
    for (int r = 0; r < 4; ++r) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) s[i] = kb_cube(kb_add(s[i], D_RC16_EXT_INIT[r][i]));
        p2_ext_layer16(s);
    }
    #pragma unroll
    for (int r = 0; r < 20; ++r) {
        s[0] = kb_cube(kb_add(s[0], D_RC16_INT[r]));
        uint32_t sum = 0;
        #pragma unroll
        for (int i = 0; i < 16; ++i) sum = kb_add(sum, s[i]);
        #pragma unroll
        for (int i = 0; i < 16; ++i) s[i] = kb_add(sum, kb_mul(s[i], D_DIAG16[i]));
    }
    #pragma unroll
    for (int r = 0; r < 4; ++r) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) s[i] = kb_cube(kb_add(s[i], D_RC16_EXT_FINAL[r][i]));
        p2_ext_layer16(s);
    }
}

static void poseidon2_16_host(uint32_t s[16]) {
    p2_ext_layer16(s);
    for (int r = 0; r < 4; ++r) {
        for (int i = 0; i < 16; ++i) s[i] = kb_cube(kb_add(s[i], H_RC16_EXT_INIT[r][i]));
        p2_ext_layer16(s);
    }
    for (int r = 0; r < 20; ++r) {
        s[0] = kb_cube(kb_add(s[0], H_RC16_INT[r]));
        uint32_t sum = 0;
        for (int i = 0; i < 16; ++i) sum = kb_add(sum, s[i]);
        for (int i = 0; i < 16; ++i) s[i] = kb_add(sum, kb_mul(s[i], H_DIAG16[i]));
    }
    for (int r = 0; r < 4; ++r) {
        for (int i = 0; i < 16; ++i) s[i] = kb_cube(kb_add(s[i], H_RC16_EXT_FINAL[r][i]));
        p2_ext_layer16(s);
    }
}

// Kernel 1: Bit-reversal permutation + iterative Cooley-Tukey Radix-2 NTT stage
__global__ void bit_reverse_kernel(const uint32_t* __restrict__ in, uint32_t* __restrict__ out, uint32_t n, uint32_t log_n) {
    uint32_t idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) {
        uint32_t rev = __brev(idx) >> (32 - log_n);
        out[rev] = in[idx];
    }
}

__global__ void ntt_stage_kernel(uint32_t* data, const uint32_t* __restrict__ twiddles, uint32_t n, uint32_t half_len, uint32_t twiddle_step) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint32_t num_bf = n >> 1;
    if (tid >= num_bf) return;
    uint32_t mask = half_len - 1;
    uint32_t j = tid & mask;
    uint32_t block = tid >> (31 - __clz(half_len));
    uint32_t i0 = (block * (half_len << 1)) + j;
    uint32_t i1 = i0 + half_len;
    uint32_t w = twiddles[j * twiddle_step];
    uint32_t u = data[i0];
    uint32_t v = kb_mul(data[i1], w);
    data[i0] = kb_add(u, v);
    data[i1] = kb_sub(u, v);
}

__global__ void scale_kernel(uint32_t* data, uint32_t n, uint32_t inv_n) {
    uint32_t idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) data[idx] = kb_mul(data[idx], inv_n);
}

// Kernel 2: Bottom-up Poseidon2-16 Merkle compression (pairs of 8-element digests -> 8-element digest)
__global__ void merkle_layer_kernel(const uint32_t* __restrict__ prev, uint32_t* __restrict__ next, uint32_t num_parents) {
    uint32_t p = blockIdx.x * blockDim.x + threadIdx.x;
    if (p >= num_parents) return;
    uint32_t st[16];
    const uint32_t* left = prev + (size_t)(2 * p) * 8;
    const uint32_t* right = prev + (size_t)(2 * p + 1) * 8;
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        st[i] = left[i];
        st[8 + i] = right[i];
    }
    poseidon2_16_device(st);
    uint32_t* dst = next + (size_t)p * 8;
    #pragma unroll
    for (int i = 0; i < 8; ++i) dst[i] = st[i];
}

// Kernel 3: WHIR PoW grinding (find smallest nonce s.t. poseidon2_16(challenge || nonce)[0] has `pow_bits` trailing zeros)
__global__ void pow_grind_kernel(const uint32_t* __restrict__ chall, uint32_t base_nonce, uint32_t mask, uint32_t* __restrict__ found_nonce) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint32_t nonce = base_nonce + tid;
    uint32_t st[16];
    #pragma unroll
    for (int i = 0; i < 8; ++i) st[i] = chall[i];
    st[8] = nonce % P;
    #pragma unroll
    for (int i = 9; i < 16; ++i) st[i] = 0u;
    poseidon2_16_device(st);
    if ((st[0] & mask) == 0u) {
        atomicMin(found_nonce, nonce);
    }
}

static void host_ntt(std::vector<uint32_t>& a, bool inverse) {
    uint32_t n = (uint32_t)a.size();
    uint32_t log_n = 0;
    while ((1u << log_n) < n) ++log_n;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t rev = 0;
        for (uint32_t b = 0; b < log_n; ++b) if ((i >> b) & 1u) rev |= 1u << (log_n - 1 - b);
        if (i < rev) std::swap(a[i], a[rev]);
    }
    uint32_t root = kb_pow(GEN, (P - 1) / n);
    if (inverse) root = kb_pow(root, P - 2);
    for (uint32_t len = 2; len <= n; len <<= 1) {
        uint32_t half = len >> 1;
        uint32_t wlen = kb_pow(root, n / len);
        for (uint32_t i = 0; i < n; i += len) {
            uint32_t w = 1u;
            for (uint32_t j = 0; j < half; ++j) {
                uint32_t u = a[i + j];
                uint32_t v = kb_mul(a[i + j + half], w);
                a[i + j] = kb_add(u, v);
                a[i + j + half] = kb_sub(u, v);
                w = kb_mul(w, wlen);
            }
        }
    }
    if (inverse) {
        uint32_t inv_n = kb_pow(n, P - 2);
        for (uint32_t& x : a) x = kb_mul(x, inv_n);
    }
}

#define CUDA_CHECK(x) do { cudaError_t e = (x); if (e != cudaSuccess) { fprintf(stderr, "CUDA error %s at %d\n", cudaGetErrorString(e), __LINE__); exit(1); } } while(0)

int main() {
    cudaDeviceProp prop;
    CUDA_CHECK(cudaGetDeviceProperties(&prop, 0));

    // Initialize exact Plonky3 DIAG16 constants
    uint32_t half = kb_pow(2u, P - 2);
    uint32_t diag[16] = {
        P - 2, 1, 2, half, 3, 4, P - half, P - 3, P - 4,
        kb_pow(half, 8), kb_pow(half, 3), kb_pow(half, 24),
        P - kb_pow(half, 8), P - kb_pow(half, 3), P - kb_pow(half, 4), P - kb_pow(half, 24)
    };
    memcpy(H_DIAG16, diag, sizeof(diag));
    CUDA_CHECK(cudaMemcpyToSymbol(D_DIAG16, diag, sizeof(diag)));

    size_t free_b = 0, total_b = 0;
    CUDA_CHECK(cudaMemGetInfo(&free_b, &total_b));
    size_t peak_used_b = total_b - free_b;

    printf("{\n");
    printf("  \"schema\": \"hbs14-gpu-whir-primitives-cuda-v1\",\n");
    printf("  \"device_name\": \"%s\",\n", prop.name);
    printf("  \"compute_capability\": \"%d.%d\",\n", prop.major, prop.minor);
    printf("  \"sm_count\": %d,\n", prop.multiProcessorCount);
    printf("  \"total_vram_mib\": %.2f,\n", (double)total_b / (1024.0 * 1024.0));
    printf("  \"initial_free_vram_mib\": %.2f,\n", (double)free_b / (1024.0 * 1024.0));

    // 1. NTT Benchmarks across 2^16, 2^18, 2^20, 2^22
    printf("  \"ntt_benchmarks\": [\n");
    uint32_t log_sizes[] = {16, 18, 20, 22};
    for (int s_idx = 0; s_idx < 4; ++s_idx) {
        uint32_t log_n = log_sizes[s_idx];
        uint32_t n = 1u << log_n;
        std::vector<uint32_t> h_in(n), h_out(n), h_back(n);
        for (uint32_t i = 0; i < n; ++i) h_in[i] = (uint32_t)(((uint64_t)i * 2654435761ULL + 17ULL) % P);

        uint32_t root = kb_pow(GEN, (P - 1) / n);
        uint32_t inv_root = kb_pow(root, P - 2);
        std::vector<uint32_t> h_tw(n / 2), h_itw(n / 2);
        h_tw[0] = 1u; h_itw[0] = 1u;
        for (uint32_t i = 1; i < n / 2; ++i) {
            h_tw[i] = kb_mul(h_tw[i - 1], root);
            h_itw[i] = kb_mul(h_itw[i - 1], inv_root);
        }

        uint32_t *d_in, *d_buf, *d_tw, *d_itw;
        CUDA_CHECK(cudaMalloc(&d_in, n * sizeof(uint32_t)));
        CUDA_CHECK(cudaMalloc(&d_buf, n * sizeof(uint32_t)));
        CUDA_CHECK(cudaMalloc(&d_tw, (n / 2) * sizeof(uint32_t)));
        CUDA_CHECK(cudaMalloc(&d_itw, (n / 2) * sizeof(uint32_t)));
        CUDA_CHECK(cudaMemcpy(d_tw, h_tw.data(), (n / 2) * sizeof(uint32_t), cudaMemcpyHostToDevice));
        CUDA_CHECK(cudaMemcpy(d_itw, h_itw.data(), (n / 2) * sizeof(uint32_t), cudaMemcpyHostToDevice));

        cudaEvent_t ev0, ev1, ev2, ev3;
        cudaEventCreate(&ev0); cudaEventCreate(&ev1); cudaEventCreate(&ev2); cudaEventCreate(&ev3);

        // Warmup
        CUDA_CHECK(cudaMemcpy(d_in, h_in.data(), n * sizeof(uint32_t), cudaMemcpyHostToDevice));
        bit_reverse_kernel<<<(n + 255) / 256, 256>>>(d_in, d_buf, n, log_n);
        for (uint32_t stage = 0; stage < log_n; ++stage) {
            uint32_t half = 1u << stage;
            uint32_t step = n >> (stage + 1);
            ntt_stage_kernel<<<((n >> 1) + 255) / 256, 256>>>(d_buf, d_tw, n, half, step);
        }
        CUDA_CHECK(cudaDeviceSynchronize());

        // Timed Forward NTT (H2D + Kernel + D2H)
        cudaEventRecord(ev0);
        CUDA_CHECK(cudaMemcpy(d_in, h_in.data(), n * sizeof(uint32_t), cudaMemcpyHostToDevice));
        cudaEventRecord(ev1);
        bit_reverse_kernel<<<(n + 255) / 256, 256>>>(d_in, d_buf, n, log_n);
        for (uint32_t stage = 0; stage < log_n; ++stage) {
            uint32_t half = 1u << stage;
            uint32_t step = n >> (stage + 1);
            ntt_stage_kernel<<<((n >> 1) + 255) / 256, 256>>>(d_buf, d_tw, n, half, step);
        }
        cudaEventRecord(ev2);
        CUDA_CHECK(cudaMemcpy(h_out.data(), d_buf, n * sizeof(uint32_t), cudaMemcpyDeviceToHost));
        cudaEventRecord(ev3);
        CUDA_CHECK(cudaEventSynchronize(ev3));

        float h2d_ms = 0, kern_ms = 0, d2h_ms = 0;
        cudaEventElapsedTime(&h2d_ms, ev0, ev1);
        cudaEventElapsedTime(&kern_ms, ev1, ev2);
        cudaEventElapsedTime(&d2h_ms, ev2, ev3);

        // Roundtrip INTT verification on GPU
        bit_reverse_kernel<<<(n + 255) / 256, 256>>>(d_buf, d_in, n, log_n);
        for (uint32_t stage = 0; stage < log_n; ++stage) {
            uint32_t half = 1u << stage;
            uint32_t step = n >> (stage + 1);
            ntt_stage_kernel<<<((n >> 1) + 255) / 256, 256>>>(d_in, d_itw, n, half, step);
        }
        scale_kernel<<<(n + 255) / 256, 256>>>(d_in, n, kb_pow(n, P - 2));
        CUDA_CHECK(cudaMemcpy(h_back.data(), d_in, n * sizeof(uint32_t), cudaMemcpyDeviceToHost));
        bool roundtrip_ok = (h_back == h_in);

        // Single-thread CPU reference check (exact match!)
        auto cpu_t0 = std::chrono::steady_clock::now();
        std::vector<uint32_t> cpu_ref = h_in;
        host_ntt(cpu_ref, false);
        double cpu_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - cpu_t0).count();
        bool cpu_exact_match = (cpu_ref == h_out);

        CUDA_CHECK(cudaMemGetInfo(&free_b, &total_b));
        if (total_b - free_b > peak_used_b) peak_used_b = total_b - free_b;

        printf("    {\"log_n\": %u, \"n\": %u, \"h2d_ms\": %.4f, \"gpu_kernel_ms\": %.4f, \"d2h_ms\": %.4f, \"gpu_total_ms\": %.4f, \"cpu_1t_ms\": %.3f, \"kernel_speedup_vs_cpu1t\": %.2f, \"bit_exact_cpu_match\": %s, \"roundtrip_intt_ok\": %s}%s\n",
               log_n, n, h2d_ms, kern_ms, d2h_ms, h2d_ms + kern_ms + d2h_ms, cpu_ms,
               cpu_ms / (double)kern_ms,
               cpu_exact_match ? "true" : "false",
               roundtrip_ok ? "true" : "false",
               s_idx + 1 < 4 ? "," : "");

        cudaEventDestroy(ev0); cudaEventDestroy(ev1); cudaEventDestroy(ev2); cudaEventDestroy(ev3);
        cudaFree(d_in); cudaFree(d_buf); cudaFree(d_tw); cudaFree(d_itw);
    }
    printf("  ],\n");

    // 2. Poseidon2-16 Merkle Tree Benchmarks across 2^16, 2^18, 2^20 leaves
    printf("  \"poseidon2_merkle_benchmarks\": [\n");
    uint32_t m_logs[] = {16, 18, 20};
    for (int m_idx = 0; m_idx < 3; ++m_idx) {
        uint32_t log_l = m_logs[m_idx];
        uint32_t leaves = 1u << log_l;
        std::vector<uint32_t> h_leaves((size_t)leaves * 8);
        for (size_t i = 0; i < h_leaves.size(); ++i) h_leaves[i] = (uint32_t)((i * 1103515245ULL + 12345ULL) % P);

        uint32_t *d_a, *d_b;
        CUDA_CHECK(cudaMalloc(&d_a, h_leaves.size() * sizeof(uint32_t)));
        CUDA_CHECK(cudaMalloc(&d_b, (h_leaves.size() / 2) * sizeof(uint32_t)));

        cudaEvent_t ev0, ev1, ev2;
        cudaEventCreate(&ev0); cudaEventCreate(&ev1); cudaEventCreate(&ev2);

        cudaEventRecord(ev0);
        CUDA_CHECK(cudaMemcpy(d_a, h_leaves.data(), h_leaves.size() * sizeof(uint32_t), cudaMemcpyHostToDevice));
        cudaEventRecord(ev1);
        uint32_t* src = d_a;
        uint32_t* dst = d_b;
        uint32_t cur = leaves;
        while (cur > 1) {
            uint32_t parents = cur >> 1;
            merkle_layer_kernel<<<(parents + 255) / 256, 256>>>(src, dst, parents);
            std::swap(src, dst);
            cur = parents;
        }
        cudaEventRecord(ev2);
        uint32_t gpu_root[8];
        CUDA_CHECK(cudaMemcpy(gpu_root, src, 8 * sizeof(uint32_t), cudaMemcpyDeviceToHost));
        CUDA_CHECK(cudaDeviceSynchronize());

        float h2d_ms = 0, kern_ms = 0;
        cudaEventElapsedTime(&h2d_ms, ev0, ev1);
        cudaEventElapsedTime(&kern_ms, ev1, ev2);

        // CPU reference Merkle tree (exact verification on 2^16, and timed on all sizes!)
        auto cpu_t0 = std::chrono::steady_clock::now();
        std::vector<uint32_t> c_cur = h_leaves;
        uint32_t c_n = leaves;
        while (c_n > 1) {
            uint32_t parents = c_n >> 1;
            std::vector<uint32_t> c_next((size_t)parents * 8);
            for (uint32_t p = 0; p < parents; ++p) {
                uint32_t st[16];
                memcpy(st, &c_cur[(size_t)(2 * p) * 8], 8 * sizeof(uint32_t));
                memcpy(st + 8, &c_cur[(size_t)(2 * p + 1) * 8], 8 * sizeof(uint32_t));
                poseidon2_16_host(st);
                memcpy(&c_next[(size_t)p * 8], st, 8 * sizeof(uint32_t));
            }
            c_cur.swap(c_next);
            c_n = parents;
        }
        double cpu_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - cpu_t0).count();
        bool root_match = (memcmp(gpu_root, c_cur.data(), 8 * sizeof(uint32_t)) == 0);

        CUDA_CHECK(cudaMemGetInfo(&free_b, &total_b));
        if (total_b - free_b > peak_used_b) peak_used_b = total_b - free_b;

        printf("    {\"log_leaves\": %u, \"leaves\": %u, \"h2d_ms\": %.4f, \"gpu_kernel_ms\": %.4f, \"gpu_total_ms\": %.4f, \"cpu_1t_ms\": %.3f, \"kernel_speedup_vs_cpu1t\": %.2f, \"bit_exact_root_match\": %s, \"root_hex\": \"%08x%08x%08x%08x%08x%08x%08x%08x\"}%s\n",
               log_l, leaves, h2d_ms, kern_ms, h2d_ms + kern_ms, cpu_ms,
               cpu_ms / (double)kern_ms,
               root_match ? "true" : "false",
               gpu_root[0], gpu_root[1], gpu_root[2], gpu_root[3],
               gpu_root[4], gpu_root[5], gpu_root[6], gpu_root[7],
               m_idx + 1 < 3 ? "," : "");

        cudaEventDestroy(ev0); cudaEventDestroy(ev1); cudaEventDestroy(ev2);
        cudaFree(d_a); cudaFree(d_b);
    }
    printf("  ],\n");

    // 3. WHIR PoW Grinding Benchmark (16, 20, 22 bits)
    printf("  \"pow_grinding_benchmarks\": [\n");
    uint32_t h_chall[8] = {0x14140001u, 0x22220002u, 0x33330003u, 0x44440004u,
                           0x55550005u, 0x66660006u, 0x77770007u, 0x08080008u};
    uint32_t *d_chall, *d_found;
    CUDA_CHECK(cudaMalloc(&d_chall, 8 * sizeof(uint32_t)));
    CUDA_CHECK(cudaMalloc(&d_found, sizeof(uint32_t)));
    CUDA_CHECK(cudaMemcpy(d_chall, h_chall, 8 * sizeof(uint32_t), cudaMemcpyHostToDevice));

    uint32_t pow_list[] = {16, 20, 22};
    for (int p_idx = 0; p_idx < 3; ++p_idx) {
        uint32_t bits = pow_list[p_idx];
        uint32_t mask = (1u << bits) - 1u;
        uint32_t init = 0xFFFFFFFFu;
        CUDA_CHECK(cudaMemcpy(d_found, &init, sizeof(uint32_t), cudaMemcpyHostToDevice));

        auto t0 = std::chrono::steady_clock::now();
        uint32_t batch = 1u << 22; // 4.19M candidates per launch
        uint32_t base = 0;
        uint32_t found = 0xFFFFFFFFu;
        while (found == 0xFFFFFFFFu) {
            pow_grind_kernel<<<batch / 256, 256>>>(d_chall, base, mask, d_found);
            CUDA_CHECK(cudaMemcpy(&found, d_found, sizeof(uint32_t), cudaMemcpyDeviceToHost));
            base += batch;
        }
        double gpu_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

        // Independently verify witness on host CPU!
        uint32_t st[16] = {0};
        memcpy(st, h_chall, 8 * sizeof(uint32_t));
        st[8] = found % P;
        poseidon2_16_host(st);
        bool witness_ok = ((st[0] & mask) == 0u);
        double mh_per_sec = ((double)base / 1e6) / (gpu_ms / 1000.0);

        printf("    {\"pow_bits\": %u, \"witness_nonce\": %u, \"candidates_evaluated\": %u, \"gpu_wall_ms\": %.3f, \"throughput_mhash_per_s\": %.2f, \"cpu_verified\": %s}%s\n",
               bits, found, base, gpu_ms, mh_per_sec, witness_ok ? "true" : "false",
               p_idx + 1 < 3 ? "," : "");
    }
    printf("  ],\n");
    cudaFree(d_chall); cudaFree(d_found);

    printf("  \"peak_device_vram_used_mib\": %.2f,\n", (double)peak_used_b / (1024.0 * 1024.0));
    printf("  \"integration_honesty_note\": \"Stand-alone RTX 5080 CUDA kernels operating on exact KoalaBear (Plonky3) WHIR primitives (NTT, Poseidon2-16 Merkle tree, PoW grinding), bit-exact verified against host CPU. Full end-to-end proofs in hbs14-v1/v2 receipts are executed by unmodified pinned spartan-whir (CPU Rayon, 0 MiB VRAM).\"\n");
    printf("}\n");
    return 0;
}
