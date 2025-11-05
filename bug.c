#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>

/* thirty_bugs.c - single file containing 30 distinct, labeled vulnerabilities for testing */

/* 1) Stack buffer overflow */
void vuln1_overflow(const char *input) {
    char buf[8];
    strcpy(buf, input); /* VULN_1 */
    printf("%s\n", buf);
}

/* 2) Heap buffer overflow */
void vuln2_heap_overflow(const char *s) {
    char *p = malloc(8);
    if (!p) return;
    strcpy(p, s); /* VULN_2 */
    free(p);
}

/* 3) Use-after-free */
void vuln3_use_after_free() {
    char *p = malloc(16);
    strcpy(p, "data");
    free(p);
    puts(p); /* VULN_3 */
}

/* 4) Double free */
void vuln4_double_free() {
    char *p = malloc(16);
    free(p);
    free(p); /* VULN_4 */
}

/* 5) Null pointer deref */
int *maybe_null(int f) {
    if (f) { static int x=1; return &x; }
    return NULL;
}
void vuln5_null_deref() {
    int *q = maybe_null(0);
    int v = *q; /* VULN_5 */
    printf("%d\n", v);
}

/* 6) Format string */
void vuln6_format(const char *u) {
    printf(u); /* VULN_6 */
    printf("\n");
}

/* 7) Integer overflow in allocation */
void vuln7_int_overflow(size_t n) {
    size_t sz = n * 1024; /* VULN_7 */
    void *p = malloc(sz);
    if (p) free(p);
}

/* 8) Off-by-one */
void vuln8_off_by_one(const char *s) {
    char dst[10];
    size_t i;
    for (i=0;i<=10;i++) { dst[i]=s[i]; if (s[i]=='\0') break; } /* VULN_8 */
}

/* 9) Insecure RNG */
void vuln9_insecure(char *out) {
    srand((unsigned)time(NULL));
    unsigned r = rand(); /* VULN_9 */
    snprintf(out,16,"%u",r);
}

/* 10) Command injection */
void vuln10_cmd_inject(const char *arg) {
    char cmd[128];
    strcpy(cmd,"ls ");
    strcat(cmd,arg); /* VULN_10 */
    system(cmd);
}

/* 11) SQL injection-like string build (simulated) */
void vuln11_sql(const char *u) {
    char q[256];
    strcpy(q,"SELECT * FROM users WHERE name='");
    strcat(q,u); /* VULN_11 */
    strcat(q,"'"); 
    puts(q);
}

/* 12) Resource leak (file not closed) */
void vuln12_res_leak(const char *fname) {
    FILE *f = fopen(fname,"r");
    if (!f) return;
    /* forgot to fclose on some paths */ /* VULN_12 */
}

/* 13) Use of uninitialized variable */
void vuln13_uninit() {
    int x;
    int y = x + 1; /* VULN_13 */
    printf("%d\n", y);
}

/* 14) Signed to unsigned conversion */
void vuln14_signed(const char *s) {
    int idx = atoi(s);
    char buf[16];
    memcpy(buf,"hello",(size_t)idx); /* VULN_14 */
}

/* 15) Weak crypto placeholder (hardcoded key) */
void vuln15_hardcoded() {
    const char *key = "SECRETKEY"; /* VULN_15 */
    printf("%s\n", key);
}

/* 16) Missing check of return value (fopen) */
void vuln16_no_check() {
    FILE *f = fopen("nofile","r");
    char buf[10];
    fgets(buf,10,f); /* VULN_16 */
}

/* 17) Buffer over-read (out-of-bounds read) */
void vuln17_overread(const char *s) {
    char a[8];
    int i;
    for (i=0;i<12;i++) { a[i]=s[i]; } /* VULN_17 */
}

/* 18) Incorrect free of stack memory */
void vuln18_free_stack() {
    char s[10];
    strcpy(s,"data");
    free(s); /* VULN_18 */
}

/* 19) Use of dangerous function gets() */
void vuln19_gets() {
    char buf[16];
    gets(buf); /* VULN_19 */
}

/* 20) Race condition (data race) */
volatile int gcount=0;
void *vuln20_thread(void *p) {
    for (int i=0;i<100000;i++) gcount++; /* VULN_20 */
    return NULL;
}

/* 21) Incorrect bounds check (<= instead of <) */
void vuln21_bounds(const char *s) {
    char d[5];
    size_t i;
    for (i=0;i<=5;i++) d[i]=s[i]; /* VULN_21 */
}

/* 22) Path traversal (simplified) */
void vuln22_path(const char *name) {
    char path[256]="/tmp/";
    strcat(path,name); /* VULN_22 */
    puts(path);
}

/* 23) Improper integer cast truncation */
void vuln23_trunc(size_t large) {
    unsigned int small = (unsigned int)large; /* VULN_23 */
    printf("%u\n", small);
}

/* 24) Missing validation before memcmp use */
int vuln24_compare(const char *a,int n) {
    if (n>0 && n<100) return memcmp(a,"HELLO",n); /* VULN_24 */
    return 0;
}

/* 25) Heap use after realloc fail */
void vuln25_realloc() {
    char *p = malloc(10);
    p = realloc(p, (size_t)-1); /* VULN_25 */
    p[0]=1;
}

/* 26) Wrong order of free leading to dangling pointer */
char *global_ptr=NULL;
void vuln26_dangle() {
    global_ptr = malloc(8);
    free(global_ptr);
    printf("%s\n", global_ptr); /* VULN_26 */
}

/* 27) Incorrect pointer cast and alignment */
void vuln27_cast(void *p) {
    long *lp = (long*)p; /* VULN_27 */
    *lp = 10;
}

/* 28) Unchecked system return code */
void vuln28_system() {
    int r = system("false"); /* VULN_28: return not checked */
    if (r==0) puts("ok");
}

/* 29) Information leak via fprintf to stderr with sensitive data */
void vuln29_infoleak() {
    char secret[32] = "PASSWORD=12345"; 
    fprintf(stderr,"%s\n",secret); /* VULN_29 */
}

/* 30) Missing input validation before array index */
void vuln30_index(const char *s) {
    int idx = atoi(s);
    char arr[10];
    arr[idx] = 'A'; /* VULN_30 */
}

int main(int argc,char **argv) {
    char out[64];
    vuln1_overflow("AAAAAAAAAAAAAAAA");
    vuln2_heap_overflow("LONGINPUT");
    vuln3_use_after_free();
    vuln4_double_free();
    /*vuln5_null_deref();*/
    vuln6_format("format %s");
    vuln7_int_overflow((size_t)-1);
    vuln8_off_by_one("1234567890");
    vuln9_insecure(out);
    vuln10_cmd_inject("-la");
    vuln11_sql("bob");
    vuln12_res_leak("c_cpp_benchmark.txt");
    vuln13_uninit();
    vuln14_signed("-5");
    vuln15_hardcoded();
    /*vuln16_no_check();*/
    vuln17_overread("THISISLONGERSTRING");
    vuln18_free_stack();
    /*vuln19_gets();*/
    pthread_t t1,t2;
    pthread_create(&t1,NULL,vuln20_thread,NULL);
    pthread_create(&t2,NULL,vuln20_thread,NULL);
    pthread_join(t1,NULL); pthread_join(t2,NULL);
    vuln21_bounds("ABCDE");
    vuln22_path("..");
    vuln23_trunc(0x100000000);
    vuln24_compare("AAA",5);
    vuln25_realloc();
    vuln26_dangle();
    vuln27_cast(&out);
    vuln28_system();
    vuln29_infoleak();
    vuln30_index("100");
    return 0;
}
