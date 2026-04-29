/*
 * KMP Password Lock with Decoy-digit Support & Temporary Passwords
 *
 * 虚位密码原理：
 *   用户可在真实密码前后任意插入"干扰位"（decoy digits），系统
 *   用 KMP 算法在输入串中搜索真实密码子串，匹配即视为合法。
 *
 * 临时密码两种模式：
 *   A) 时间型 —— 在 [valid_from, valid_until] 时间段内有效
 *   B) 次数型 —— 按序编号，当前号码用完自动切换到下一号码
 *
 * 编译：gcc -Wall -o kmp_lock kmp_password_lock.c  (CodeBlocks 默认 GCC)
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

/* ================================================================
 *  常量定义
 * ================================================================ */
#define MAX_REG       10       /* 最多常规密码数        */
#define MAX_TIME_TMP  10       /* 最多时间型临时密码数  */
#define MAX_CNT_TMP   20       /* 最多次数型临时密码数  */
#define PWD_LEN       64       /* 密码最大长度          */
#define INPUT_LEN     256      /* 输入串最大长度        */

/* ================================================================
 *  KMP 算法
 * ================================================================ */

/*
 * 构建失配函数 (failure / partial-match table)
 * fail[i] = 模式串 pat[0..i] 最长真前后缀的长度
 */
static void build_fail(const char *pat, int *fail, int m) {
    int k = 0;
    fail[0] = 0;
    for (int i = 1; i < m; i++) {
        while (k > 0 && pat[k] != pat[i])
            k = fail[k - 1];
        if (pat[k] == pat[i])
            k++;
        fail[i] = k;
    }
}

/*
 * 在 text 中搜索 pat，找到返回 1，否则返回 0
 * 利用 KMP 实现 O(n+m) 匹配
 */
static int kmp_search(const char *text, const char *pat) {
    int n = (int)strlen(text);
    int m = (int)strlen(pat);
    if (m == 0 || n < m) return 0;

    int *fail = (int *)malloc(m * sizeof(int));
    if (!fail) return 0;
    build_fail(pat, fail, m);

    int q = 0;
    for (int i = 0; i < n; i++) {
        while (q > 0 && pat[q] != text[i])
            q = fail[q - 1];
        if (pat[q] == text[i])
            q++;
        if (q == m) {
            free(fail);
            return 1;   /* 找到 */
        }
    }
    free(fail);
    return 0;
}

/* ================================================================
 *  常规密码
 * ================================================================ */
static char reg_pwd[MAX_REG][PWD_LEN];
static int  reg_n = 0;

/* ================================================================
 *  时间型临时密码
 * ================================================================ */
typedef struct {
    char   pwd[PWD_LEN];
    time_t valid_from;
    time_t valid_until;
} TimeTmpPwd;

static TimeTmpPwd time_tmp[MAX_TIME_TMP];
static int        time_tmp_n = 0;

/* ================================================================
 *  次数型临时密码（按序编号）
 * ================================================================ */
typedef struct {
    int  serial;        /* 序号，从 1 开始 */
    char pwd[PWD_LEN];
    int  max_use;       /* 最大可用次数    */
    int  used;          /* 已使用次数      */
} CntTmpPwd;

static CntTmpPwd cnt_tmp[MAX_CNT_TMP];
static int       cnt_tmp_n    = 0;
static int       cnt_tmp_head = 0;  /* 当前生效的序号索引 */

/* ================================================================
 *  密码验证
 * ================================================================ */

static int check_regular(const char *in) {
    for (int i = 0; i < reg_n; i++) {
        if (kmp_search(in, reg_pwd[i])) {
            printf("  [KMP] 常规密码匹配: 模式 \"%s\" 存在于输入串中\n",
                   reg_pwd[i]);
            return 1;
        }
    }
    return 0;
}

static int check_time_tmp(const char *in) {
    time_t now = time(NULL);
    for (int i = 0; i < time_tmp_n; i++) {
        if (now < time_tmp[i].valid_from || now > time_tmp[i].valid_until)
            continue;
        if (kmp_search(in, time_tmp[i].pwd)) {
            printf("  [KMP] 时间型临时密码匹配: 模式 \"%s\"\n",
                   time_tmp[i].pwd);
            return 1;
        }
    }
    return 0;
}

static int check_cnt_tmp(const char *in) {
    /* 跳过已耗尽的次数型密码 */
    while (cnt_tmp_head < cnt_tmp_n &&
           cnt_tmp[cnt_tmp_head].used >= cnt_tmp[cnt_tmp_head].max_use)
        cnt_tmp_head++;

    if (cnt_tmp_head >= cnt_tmp_n) return 0;

    CntTmpPwd *c = &cnt_tmp[cnt_tmp_head];
    if (kmp_search(in, c->pwd)) {
        c->used++;
        printf("  [KMP] 次数型临时密码 #%03d 匹配: 模式 \"%s\" [已用 %d/%d 次]\n",
               c->serial, c->pwd, c->used, c->max_use);
        if (c->used >= c->max_use) {
            printf("  >> 临时密码 #%03d 次数已耗尽，自动失效\n", c->serial);
            cnt_tmp_head++;
            if (cnt_tmp_head < cnt_tmp_n)
                printf("  >> 下一个临时密码 #%03d 已生效\n",
                       cnt_tmp[cnt_tmp_head].serial);
            else
                printf("  >> 已无可用次数型临时密码\n");
        }
        return 1;
    }
    return 0;
}

static void do_verify(void) {
    char input[INPUT_LEN];
    printf("请输入密码串 (可在真实密码前后插入干扰位): ");
    scanf("%255s", input);

    printf("\n--- 验证输入: \"%s\" ---\n", input);
    if (check_regular(input) || check_time_tmp(input) || check_cnt_tmp(input))
        printf(">>> 解锁成功 <<<\n");
    else
        printf(">>> 验证失败，拒绝访问 <<<\n");
}

/* ================================================================
 *  密码管理
 * ================================================================ */

static void add_regular(void) {
    if (reg_n >= MAX_REG) {
        printf("常规密码已满 (上限 %d)\n", MAX_REG);
        return;
    }
    printf("输入新常规密码: ");
    scanf("%63s", reg_pwd[reg_n]);
    reg_n++;
    printf("已添加，当前共 %d 个常规密码\n", reg_n);
}

static void add_time_tmp(void) {
    if (time_tmp_n >= MAX_TIME_TMP) {
        printf("时间型临时密码已满 (上限 %d)\n", MAX_TIME_TMP);
        return;
    }
    int minutes;
    printf("输入临时密码: ");
    scanf("%63s", time_tmp[time_tmp_n].pwd);
    printf("有效时长 (分钟): ");
    scanf("%d", &minutes);

    time_t now = time(NULL);
    time_tmp[time_tmp_n].valid_from  = now;
    time_tmp[time_tmp_n].valid_until = now + (time_t)(minutes * 60);

    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S",
             localtime(&time_tmp[time_tmp_n].valid_until));
    printf("临时密码 \"%s\" 将于 %s 失效\n", time_tmp[time_tmp_n].pwd, buf);
    time_tmp_n++;
}

static void add_cnt_tmp(void) {
    if (cnt_tmp_n >= MAX_CNT_TMP) {
        printf("次数型临时密码已满 (上限 %d)\n", MAX_CNT_TMP);
        return;
    }
    int uses;
    printf("输入临时密码: ");
    scanf("%63s", cnt_tmp[cnt_tmp_n].pwd);
    printf("最大可用次数: ");
    scanf("%d", &uses);
    cnt_tmp[cnt_tmp_n].serial  = cnt_tmp_n + 1;
    cnt_tmp[cnt_tmp_n].max_use = (uses > 0) ? uses : 1;
    cnt_tmp[cnt_tmp_n].used    = 0;
    printf("次数型临时密码 #%03d \"%s\" 已创建 (可用 %d 次)\n",
           cnt_tmp[cnt_tmp_n].serial, cnt_tmp[cnt_tmp_n].pwd, uses);
    /* 若这是序列中第一个可用的，自动作为 head */
    cnt_tmp_n++;
}

static void list_all(void) {
    int i;
    printf("\n======= 常规密码 (%d/%d) =======\n", reg_n, MAX_REG);
    for (i = 0; i < reg_n; i++)
        printf("  [%d] \"%s\"\n", i + 1, reg_pwd[i]);

    printf("\n======= 时间型临时密码 (%d/%d) =======\n", time_tmp_n, MAX_TIME_TMP);
    time_t now = time(NULL);
    for (i = 0; i < time_tmp_n; i++) {
        char buf[32];
        strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S",
                 localtime(&time_tmp[i].valid_until));
        const char *st = (now >= time_tmp[i].valid_from &&
                          now <= time_tmp[i].valid_until) ? "有效" : "已过期";
        printf("  [%d] \"%s\" 截止 %s [%s]\n", i + 1, time_tmp[i].pwd, buf, st);
    }

    printf("\n======= 次数型临时密码 (%d/%d) =======\n", cnt_tmp_n, MAX_CNT_TMP);
    for (i = 0; i < cnt_tmp_n; i++) {
        const char *st;
        if (i < cnt_tmp_head)       st = "已失效";
        else if (i == cnt_tmp_head) st = "当前生效";
        else                        st = "等待中";
        printf("  #%03d \"%s\" [已用 %d/%d 次] [%s]\n",
               cnt_tmp[i].serial, cnt_tmp[i].pwd,
               cnt_tmp[i].used, cnt_tmp[i].max_use, st);
    }
}

/* ================================================================
 *  KMP 算法演示（展示失配函数）
 * ================================================================ */

static void kmp_demo(void) {
    char text[INPUT_LEN], pat[PWD_LEN];
    int i, m;

    printf("\n--- KMP 算法演示 ---\n");
    printf("文本串 (text) : ");
    scanf("%255s", text);
    printf("模式串 (pattern): ");
    scanf("%63s", pat);

    m = (int)strlen(pat);
    int *fail = (int *)malloc(m * sizeof(int));
    if (!fail) { printf("内存分配失败\n"); return; }
    build_fail(pat, fail, m);

    printf("\n模式串  : ");
    for (i = 0; i < m; i++) printf("%4c", pat[i]);
    printf("\n下标 j  : ");
    for (i = 0; i < m; i++) printf("%4d", i);
    printf("\nfail[j] : ");
    for (i = 0; i < m; i++) printf("%4d", fail[i]);
    printf("\n");
    printf("\n匹配结果: %s\n", kmp_search(text, pat) ? "找到 (FOUND)" : "未找到 (NOT FOUND)");

    free(fail);
}

/* ================================================================
 *  初始化默认数据
 * ================================================================ */

static void init_defaults(void) {
    /* 3 个默认常规密码 */
    strcpy(reg_pwd[reg_n++], "1234");
    strcpy(reg_pwd[reg_n++], "abcd");
    strcpy(reg_pwd[reg_n++], "8888");

    /* 1 个时间型临时密码，有效期 30 分钟 */
    strcpy(time_tmp[time_tmp_n].pwd, "T999");
    time_tmp[time_tmp_n].valid_from  = time(NULL);
    time_tmp[time_tmp_n].valid_until = time(NULL) + 1800;
    time_tmp_n++;

    /* 3 个次数型临时密码，每个可用 2 次，依次生效废止 */
    const char *seq[] = {"C001", "C002", "C003"};
    int i;
    for (i = 0; i < 3; i++) {
        strcpy(cnt_tmp[cnt_tmp_n].pwd, seq[i]);
        cnt_tmp[cnt_tmp_n].serial  = cnt_tmp_n + 1;
        cnt_tmp[cnt_tmp_n].max_use = 2;
        cnt_tmp[cnt_tmp_n].used    = 0;
        cnt_tmp_n++;
    }
}

/* ================================================================
 *  主程序
 * ================================================================ */
int main(void) {
    init_defaults();

    printf("========================================\n");
    printf("  KMP 虚位密码锁系统\n");
    printf("========================================\n");
    printf("默认常规密码    : 1234 / abcd / 8888\n");
    printf("默认时间临时密码: T999 (有效期 30 分钟)\n");
    printf("默认次数临时密码: C001(2次)->C002(2次)->C003(2次)\n");
    printf("\n虚位密码说明: 真实密码前后可插入任意干扰字符\n");
    printf("  例如密码为 1234, 输入 99912349999 也能解锁\n");
    printf("========================================\n");

    int choice;
    do {
        printf("\n========== 菜单 ==========\n");
        printf("1. 解锁 (输入密码串)\n");
        printf("2. 添加常规密码\n");
        printf("3. 添加时间型临时密码\n");
        printf("4. 添加次数型临时密码\n");
        printf("5. 查看所有密码状态\n");
        printf("6. KMP 算法演示\n");
        printf("0. 退出\n");
        printf("请选择: ");

        if (scanf("%d", &choice) != 1) {
            /* 清除非法输入 */
            int c;
            while ((c = getchar()) != '\n' && c != EOF);
            choice = -1;
        }

        switch (choice) {
            case 1:  do_verify();    break;
            case 2:  add_regular();  break;
            case 3:  add_time_tmp(); break;
            case 4:  add_cnt_tmp();  break;
            case 5:  list_all();     break;
            case 6:  kmp_demo();     break;
            case 0:  printf("退出系统。\n"); break;
            default: printf("无效选项，请重新输入。\n");
        }
    } while (choice != 0);

    return 0;
}
