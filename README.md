# Zabbix Audit Tool

連線至 Zabbix Server，自動撈取權限分配、命名規則、Tag / Template / Trigger / Macro 等設定，產生 JSON 與 HTML 分析報告。

## 需求

- Python 3.7+
- Zabbix 5.4+（API Token 認證需 5.4+，帳號密碼認證支援更早版本）

## 安裝

**複製以下三個檔案至目標電腦：**

```
zabbix_audit.py
config.yaml
requirements.txt
```

**建立虛擬環境並安裝依賴：**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 設定

編輯 `config.yaml`，填入 Zabbix 連線資訊：

```yaml
zabbix:
  url: "http://your-zabbix-server/zabbix"
```

### 認證方式（二選一）

**方式 A：API Token（建議）**

1. 登入 Zabbix Web UI
2. Administration → API tokens → Create API token
3. 選擇一個 Read-only 使用者，複製產生的 token
4. 填入 `config.yaml`：

```yaml
api_token: "your-token-here"
```

**方式 B：帳號密碼**

```yaml
username: "Admin"
password: "your-password"
```

> 帳號密碼方式不會修改任何 Zabbix 資料，login / logout session 會在程式結束時自動清除。

## 執行

```powershell
.venv\Scripts\Activate.ps1
python zabbix_audit.py
```

報告輸出至 `./reports/`：

| 檔案 | 說明 |
|------|------|
| `zabbix_audit.json` | 完整結構化資料 |
| `zabbix_audit.html` | 瀏覽器可直接開啟的視覺化報告 |

## 報告內容

| 章節 | 內容 |
|------|------|
| 權限分配 | User Group 對 Host Group 的 Read / Read-Write / Deny 矩陣 |
| 角色 Roles | Role 類型與權限規則（Zabbix 5.2+）|
| 使用者清單 | 所有帳號及其群組歸屬 |
| Host 分析 | 命名規則命中率、Tag 分佈、監控狀態、Inventory Mode |
| Template 分析 | 命名規則、繼承關係、各 Template 關聯主機數 |
| Trigger 分析 | 命名規則、Severity 分佈、Template 繼承 vs Host 自訂 |
| Macro 分析 | Global Macro 清單、Host / Template 常用 Macro 統計 |

## 自訂命名規則

在 `config.yaml` 的 `analysis.naming_patterns` 新增或修改正規表達式，報告會統計各規則的命中數與佔比：

```yaml
analysis:
  naming_patterns:
    host:
      - name: "環境前綴"
        pattern: "^(prod|stg|dev|test|uat)-"
      - name: "自訂規則"
        pattern: "^my-prefix-"
    trigger:
      - name: "含嚴重性關鍵字"
        pattern: "(critical|high|warning|info|disaster)"
    template:
      - name: "Template 前綴"
        pattern: "^Template"
```

## 離線安裝

若目標電腦無法連線網際網路，在有網路的電腦先打包套件：

```powershell
pip download -r requirements.txt -d ./packages
```

將 `packages/` 資料夾一併複製至目標電腦後離線安裝：

```powershell
pip install --no-index --find-links ./packages -r requirements.txt
```
