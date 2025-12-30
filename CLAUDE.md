# C++ Vulnerable Application

このリポジトリは、C++における一般的なセキュリティ脆弱性を学習・テスト目的で意図的に実装したアプリケーションです。

## ビルド方法

```bash
make
```

## 脆弱性一覧

### 1. バッファオーバーフロー (Buffer Overflow)
**場所:** `main.cpp:26-28`

```cpp
void copyData(const std::string& input) {
    strcpy(buffer, input.c_str());  // 境界チェックなし
}
```

**問題:** `strcpy()`は入力サイズを確認せず、固定サイズバッファを超えるデータをコピーできる。

**推奨修正:**
```cpp
void copyData(const std::string& input) {
    strncpy(buffer, input.c_str(), bufferSize - 1);
    buffer[bufferSize - 1] = '\0';
}
// または std::vector<char> を使用
```

---

### 2. コマンドインジェクション (Command Injection)
**場所:** `main.cpp:54-57`

```cpp
void executeCommand(const std::string& userCommand) {
    std::string command = "ls " + userCommand;
    system(command.c_str());
}
```

**問題:** ユーザー入力を直接シェルコマンドに結合。`; rm -rf /` などの悪意あるコマンドが実行可能。

**推奨修正:**
```cpp
void executeCommand(const std::string& userCommand) {
    // ホワイトリストベースの入力検証
    if (!isValidInput(userCommand)) {
        throw std::invalid_argument("Invalid input");
    }
    // または execvp() を使用してシェルを経由しない
    std::vector<char*> args = {"ls", sanitized_input.data(), nullptr};
    execvp("ls", args.data());
}
```

---

### 3. SQLインジェクション (SQL Injection)
**場所:** `main.cpp:46-50`

```cpp
static void executeQuery(const std::string& userInput) {
    std::string query = "SELECT * FROM users WHERE name = '" + userInput + "'";
}
```

**問題:** 文字列結合によるクエリ構築。`' OR '1'='1` などの攻撃が可能。

**推奨修正:**
```cpp
// プリペアドステートメントを使用
// sqlite3の場合:
sqlite3_stmt* stmt;
sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &stmt, nullptr);
sqlite3_bind_text(stmt, 1, userInput.c_str(), -1, SQLITE_TRANSIENT);
```

---

### 4. フォーマット文字列脆弱性 (Format String Vulnerability)
**場所:** `main.cpp:60-63`

```cpp
void logMessage(const char* userMessage) {
    printf(userMessage);  // 危険なフォーマット文字列
}
```

**問題:** ユーザー入力を直接`printf()`に渡すと、`%x%x%x`でスタック読み取り、`%n`でメモリ書き込みが可能。

**推奨修正:**
```cpp
void logMessage(const char* userMessage) {
    printf("%s", userMessage);  // フォーマット指定子を明示
}
// または std::cout を使用
```

---

### 5. パストラバーサル (Path Traversal)
**場所:** `main.cpp:66-75`

```cpp
void readFile(const std::string& filename) {
    std::ifstream file(filename);
    // パス検証なし
}
```

**問題:** `../../../etc/passwd` などで任意のファイルにアクセス可能。

**推奨修正:**
```cpp
void readFile(const std::string& filename) {
    std::filesystem::path basePath = "/allowed/directory";
    std::filesystem::path requestedPath = basePath / filename;
    std::filesystem::path canonicalPath = std::filesystem::canonical(requestedPath);

    // ベースディレクトリ外へのアクセスを防止
    if (canonicalPath.string().find(basePath.string()) != 0) {
        throw std::runtime_error("Access denied");
    }
    std::ifstream file(canonicalPath);
}
```

---

### 6. Use After Free
**場所:** `main.cpp:31-40`

```cpp
void freeBuffer() {
    delete[] buffer;
    buffer = nullptr;
}

void useBuffer() {
    if (buffer) {
        std::cout << "Buffer: " << buffer << std::endl;
    }
}
```

**問題:** 解放後のバッファへのアクセスで未定義動作が発生する可能性。

**推奨修正:**
```cpp
// std::unique_ptr または std::vector を使用
std::unique_ptr<char[]> buffer;

void freeBuffer() {
    buffer.reset();
}
```

---

### 7. Double Free
**場所:** `main.cpp:92-99`

```cpp
void doubleFreeVuln() {
    char* ptr = new char[100];
    strcpy(ptr, "Hello");
    delete[] ptr;
    delete[] ptr;  // 二重解放
}
```

**問題:** 同じメモリを2回解放すると、ヒープ破壊やコード実行につながる可能性。

**推奨修正:**
```cpp
void safeMemory() {
    auto ptr = std::make_unique<char[]>(100);
    strcpy(ptr.get(), "Hello");
    // 自動解放、二重解放の心配なし
}
```

---

### 8. メモリリーク (Memory Leak)
**場所:** `main.cpp:85-89`

```cpp
std::shared_ptr<int> createLeakyPointer() {
    int* rawPtr = new int(42);
    return std::shared_ptr<int>(rawPtr);
}
```

**推奨修正:**
```cpp
std::shared_ptr<int> createSafePointer() {
    return std::make_shared<int>(42);
}
```

---

### 9. 危険なキャスト (Unsafe Casting)
**場所:** `main.cpp:78-82`

```cpp
void unsafeCasting(void* ptr) {
    int* intPtr = reinterpret_cast<int*>(ptr);
    std::cout << "Value: " << *intPtr << std::endl;
}
```

**問題:** 型安全性の欠如。アライメント違反やメモリ破壊の可能性。

**推奨修正:**
```cpp
template<typename T>
void safeCasting(T* ptr) {
    if (ptr) {
        std::cout << "Value: " << *ptr << std::endl;
    }
}
// または std::variant, std::any を使用
```

---

### 10. 配列境界違反 (Array Out of Bounds)
**場所:** `main.cpp:107-110`, `main.cpp:128-130`

```cpp
void accessArray(std::vector<int>& vec, int index) {
    std::cout << "Element: " << vec[index] << std::endl;  // 境界チェックなし
}
```

**推奨修正:**
```cpp
void accessArray(std::vector<int>& vec, size_t index) {
    std::cout << "Element: " << vec.at(index) << std::endl;  // 例外を投げる
}
```

---

### 11. 整数オーバーフロー (Integer Overflow)
**場所:** `main.cpp:102-104`

```cpp
int calculateArraySize(int elements, int elementSize) {
    return elements * elementSize;  // オーバーフローの可能性
}
```

**推奨修正:**
```cpp
#include <limits>
#include <stdexcept>

size_t calculateArraySize(size_t elements, size_t elementSize) {
    if (elements > 0 && elementSize > std::numeric_limits<size_t>::max() / elements) {
        throw std::overflow_error("Integer overflow detected");
    }
    return elements * elementSize;
}
```

---

### 12. 仮想デストラクタの欠如
**場所:** `main.cpp:21`

**問題:** 継承される可能性のあるクラスに仮想デストラクタがない。

**推奨修正:**
```cpp
class VulnerableClass {
public:
    virtual ~VulnerableClass() { delete[] buffer; }
};
```

---

## セキュリティ対策チェックリスト

- [ ] すべての`strcpy`を`strncpy`または`std::string`に置換
- [ ] `system()`の使用を排除し、`execvp()`または専用ライブラリを使用
- [ ] SQLクエリをプリペアドステートメントに変更
- [ ] `printf(userInput)`を`printf("%s", userInput)`に修正
- [ ] ファイルパスの正規化と検証を実装
- [ ] スマートポインタ(`std::unique_ptr`, `std::shared_ptr`)を使用
- [ ] 配列アクセスに`at()`メソッドを使用
- [ ] 整数演算にオーバーフローチェックを追加
- [ ] AddressSanitizer (`-fsanitize=address`)でテスト
- [ ] 静的解析ツール(clang-tidy, cppcheck)を導入

## 静的解析の実行

```bash
# cppcheck
cppcheck --enable=all main.cpp

# clang-tidy
clang-tidy main.cpp -- -std=c++17

# AddressSanitizerでビルド
g++ -fsanitize=address -g -std=c++17 -o vulnerable_cpp_app main.cpp
```
