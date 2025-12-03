#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define SM3_BLOCK_SIZE 64
#define SM3_DIGEST_LENGTH 32

// SM3 初始向量
static const uint32_t IV0[8] = {
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
};

// 左循环（32 位）
static inline uint32_t rotl(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

// P0 置换函数
static inline uint32_t P0(uint32_t x) {
    return x ^ rotl(x, 9) ^ rotl(x, 17);
}

// P1 置换函数
static inline uint32_t P1(uint32_t x) {
    return x ^ rotl(x, 15) ^ rotl(x, 23);
}

// 恢复消息扩展函数
static void sm3_expand_block(const unsigned char block[64], uint32_t W[68], uint32_t W1[64]) {
    // 前16个字直接赋值
    for (int j = 0; j < 16; j++) {
        W[j] = ((uint32_t)block[j * 4] << 24) |
               ((uint32_t)block[j * 4 + 1] << 16) |
               ((uint32_t)block[j * 4 + 2] << 8) |
               ((uint32_t)block[j * 4 + 3]);
    }
    // 扩展剩余部分
    for (int j = 16; j < 68; j++) {
        uint32_t t = W[j - 16] ^ W[j - 9] ^ rotl(W[j - 3], 15);
        W[j] = P1(t) ^ rotl(W[j - 13], 7) ^ W[j - 6];
    }
    // W1数组赋值
    for (int j = 0; j < 64; j++) {
        W1[j] = W[j] ^ W[j + 4];
    }
}

// 恢复压缩函数
static void sm3_compress_block(uint32_t iv[8], const unsigned char block[64]) {
    uint32_t W[68], W1[64];
    sm3_expand_block(block, W, W1);

    // 初始化寄存器
    uint32_t A = iv[0], B = iv[1], C = iv[2], D = iv[3];
    uint32_t E = iv[4], F = iv[5], G = iv[6], H = iv[7];

    for (int j = 0; j < 64; j++) {
        // 常量选择
        uint32_t T = (j < 16) ? 0x79cc4519U : 0x7a879d8aU;
        // 计算 SS1 和 SS2
        uint32_t SS1 = rotl((rotl(A, 12) + E + rotl(T, j)), 7);
        uint32_t SS2 = SS1 ^ rotl(A, 12);
        uint32_t TT1, TT2;

        // 选择 FF, GG 函数
        if (j < 16) {
            uint32_t FF = A ^ B ^ C;
            uint32_t GG = E ^ F ^ G;
            TT1 = FF + D + SS2 + W1[j];
            TT2 = GG + H + SS1 + W[j];
        } else {
            uint32_t FF = (A & B) | (A & C) | (B & C);
            uint32_t GG = (E & F) | ((~E) & G);
            TT1 = FF + D + SS2 + W1[j];
            TT2 = GG + H + SS1 + W[j];
        }

        // 并行变量更新，先用临时变量保存新值
        uint32_t A1 = TT1;
        uint32_t B1 = A;
        uint32_t C1 = rotl(B, 9);
        uint32_t D1 = C;
        uint32_t E1 = P0(TT2);
        uint32_t F1 = E;
        uint32_t G1 = rotl(F, 19);
        uint32_t H1 = G;

        // 一次性赋值，保证并行更新
        A = A1;
        B = B1;
        C = C1;
        D = D1;
        E = E1;
        F = F1;
        G = G1;
        H = H1;
    }

    // 最终结果与初始向量异或
    for (int i = 0; i < 8; i++) {
        iv[i] ^= (i == 0 ? A : i == 1 ? B : i == 2 ? C : i == 3 ? D : i == 4 ? E : i == 5 ? F : i == 6 ? G : H);
    }
}

// 填充函数
static unsigned char *sm3_padding(const unsigned char *input, size_t input_len, size_t *out_len) {
    uint64_t l = (uint64_t)input_len * 8ULL; // 输入长度（比特）
    uint64_t mod512 = l % 512ULL;
    uint64_t k_bits = (mod512 < 448ULL) ? (448ULL - mod512) : (512ULL + 448ULL - mod512);
    uint64_t total_bits = l + k_bits + 64ULL;
    size_t total_bytes = (size_t)(total_bits / 8ULL);

    unsigned char *out = (unsigned char *)malloc(total_bytes);
    if (!out) return NULL;

    memcpy(out, input, input_len); // 拷贝原始数据
    out[input_len] = 0x80; // 填充 0x80
    memset(out + input_len + 1, 0, total_bytes - input_len - 1 - 8); // 填充 0

    // 填充长度信息
    for (int i = 0; i < 8; i++) {
        out[total_bytes - 8 + i] = (unsigned char)((l >> (56 - 8 * i)) & 0xFF);
    }

    *out_len = total_bytes;
    return out;
}

// SM3 哈希函数
unsigned char *sm3_hash(const unsigned char *input, size_t input_len, unsigned char *output) {
    size_t padded_len;
    unsigned char *padded = sm3_padding(input, input_len, &padded_len);
    if (!padded) return NULL;

    uint32_t iv[8];
    memcpy(iv, IV0, sizeof(iv)); // 初始化向量

    // 分块处理
    for (size_t off = 0; off < padded_len; off += 64) {
        sm3_compress_block(iv, padded + off);
    }

    free(padded);

    // 输出结果
    for (int i = 0; i < 8; i++) {
        output[i * 4 + 0] = (unsigned char)((iv[i] >> 24) & 0xFF);
        output[i * 4 + 1] = (unsigned char)((iv[i] >> 16) & 0xFF);
        output[i * 4 + 2] = (unsigned char)((iv[i] >> 8) & 0xFF);
        output[i * 4 + 3] = (unsigned char)(iv[i] & 0xFF);
    }
    return output;
}

// SM3 哈希十六进制字符串
char *sm3_hash_hex(const unsigned char *input, size_t input_len) {
    unsigned char out[32];
    if (!sm3_hash(input, input_len, out)) return NULL;

    char *s = (char *)malloc(65); // 64字符+结尾符
    if (!s) return NULL;

    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        s[i * 2] = hex[(out[i] >> 4) & 0xF];
        s[i * 2 + 1] = hex[out[i] & 0xF];
    }
    s[64] = '\0';
    return s;
}

// 命令行工具主函数
int main(int argc, char *argv[]) {
    if (argc < 3) return 1;

    char *hash_hex = NULL;
    // 字符串输入
    if (strcmp(argv[1], "-s") == 0) {
        const char *input_str = (strlen(argv[2]) == 0) ? "" : argv[2];
        hash_hex = sm3_hash_hex((const unsigned char *)input_str, strlen(input_str));
    }
    // 文件输入
    else if (strcmp(argv[1], "-f") == 0) {
        FILE *fp = fopen(argv[2], "rb");
        if (!fp) return 1;
        fseek(fp, 0, SEEK_END);
        long fsize = ftell(fp);
        fseek(fp, 0, SEEK_SET);
        unsigned char *buf = (unsigned char *)malloc(fsize);
        if (!buf) {
            fclose(fp);
            return 1;
        }
        fread(buf, 1, fsize, fp);
        fclose(fp);
        hash_hex = sm3_hash_hex(buf, fsize);
        free(buf);
    }
    // 参数错误
    else {
        return 1;
    }

    // 输出结果
    if (hash_hex) {
        printf("%s\n", hash_hex);
        free(hash_hex);
    }
    return 0;
}