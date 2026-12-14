# keepass-hello

[English](README.md) · **ภาษาไทย**

![ลายนิ้วมือเรืองแสงบนประตูตู้นิรภัยกระจก มีกุญแจทองเหลืองเรียงอยู่ด้านหลัง](docs/keepass-hello-hero.jpg)

ให้สคริปต์ Python อ่าน API key และรหัสลับอื่น ๆ จากฐานข้อมูล KeePassXC และปลดล็อกฐานข้อมูลด้วย Windows Hello (สแกนนิ้วหรือใบหน้า) แทนการพิมพ์รหัสหลัก ทำขึ้นเพื่อให้ AI coding agent ใช้ key ได้โดยไม่ต้องเห็นค่า และไม่ต้องมีใครแปะ key ลงในแชต ทุกโปรเซสที่ต้องใช้ key ยังต้องมีคนอยู่หน้าเครื่องและสแกนทุกครั้ง

## ทำอะไรได้บ้าง

- `kp.get_text()` และ `kp.get_labeled()` คืนค่ารหัสลับให้สคริปต์ที่เรียก ไม่พิมพ์อะไรออกจอ
- ปลดล็อกรหัสหลักด้วยหน้าต่าง Windows Hello ถ้าสแกนไม่ผ่านหรือกดยกเลิก จะเปิดหน้าต่างให้พิมพ์รหัสแทน สคริปต์จึงไม่ค้าง
- รหัสหลักถูกเก็บแบบเข้ารหัสเท่านั้น และเปิดได้เฉพาะเครื่องเดิม บัญชี Windows เดิม และหลังสแกนผ่าน
- รหัสหลักถูกจำไว้แค่ในโปรเซสเดียว โปรเซสถัดไปต้องสแกนใหม่
- ต้องติดตั้งเพิ่มแค่ 2 อย่าง คือ KeePassXC (ใช้ `keepassxc-cli`) และ `pywinrt` สำหรับเรียก Windows Hello ที่เหลือใช้ไลบรารีมาตรฐานของ Python

## เริ่มใช้งาน

ต้องมี Windows 10 หรือ 11 ที่ตั้งค่า Windows Hello แล้ว, [KeePassXC](https://keepassxc.org/) และ Python 3

```powershell
python -m pip install winrt-runtime winrt-Windows.Security.Credentials winrt-Windows.Security.Cryptography winrt-Windows.Storage.Streams winrt-Windows.Foundation
$env:KP_DB = "C:\path\to\Keys.kdbx"
python kp.py hello-enroll   # พิมพ์รหัสหลักครั้งเดียว แล้วสแกน 2-3 ครั้ง
python kp.py hello-status   # ขึ้นว่า enrolled
python kp.py ls             # สแกน 1 ครั้ง แล้วได้รายชื่อ entry
```

เก็บ key แต่ละชุดเป็นไฟล์แนบข้อความใน entry บรรทัดละ `label: value` แล้วอ่านจากสคริปต์แบบนี้

```python
import sys
sys.path.insert(0, r"C:\path\to\keepass-hello")
import kp

token = kp.get_labeled("Keys/api-keys.txt", "Cloudflare token")
```

## คำสั่งและการตั้งค่า

| คำสั่ง | ทำอะไร |
|---|---|
| `python kp.py ls` | แสดงรายชื่อ entry |
| `python kp.py export ENTRY OUTFILE` | เขียนไฟล์แนบออกเป็นไฟล์ ใช้เสร็จแล้วให้ลบเอง |
| `python kp.py hello-enroll` | ผูกรหัสหลักกับ Windows Hello เปลี่ยนรหัสหลักแล้วต้องรันใหม่ |
| `python kp.py hello-status` | ขึ้นว่า `enrolled` หรือบอกเหตุผลที่ยังไม่ได้ลงทะเบียน |
| `python kp.py hello-remove` | ลบกุญแจ Hello และไฟล์ที่เข้ารหัสไว้ กลับไปพิมพ์รหัสอย่างเดียว |

| ตัวแปร | ค่าเริ่มต้น | ความหมาย |
|---|---|---|
| `KP_DB` | ไม่มี ต้องตั้ง | path ของไฟล์ `.kdbx` |
| `KP_CLI` | `C:\Program Files\KeePassXC\keepassxc-cli.exe` | path ของ `keepassxc-cli` |
| `KP_NO_HELLO` | ไม่ตั้ง | ตั้งเป็น `1` เพื่อข้าม Windows Hello ในโปรเซสนั้น |
| `KP_HELLO_KEY_NAME` | `KeePassHello` | ชื่อกุญแจใน Windows Hello |
| `KP_HELLO_CHALLENGE` | `KeePassHello-unlock-v2\|` | ข้อความนำหน้า challenge ถ้าเปลี่ยนหลังลงทะเบียน ต้องลงทะเบียนใหม่ |
| `KP_HELLO_FILE` | `%LOCALAPPDATA%\kp-hello\master.bin` | ไฟล์รหัสหลักที่เข้ารหัสไว้ |

## หลักการทำงาน

**Windows Hello ใช้เซ็น ไม่ได้ใช้ถอดรหัส** API ของ Hello (`KeyCredentialManager`) ให้กุญแจ RSA ที่อยู่ใน TPM และจะเซ็นให้ก็ต่อเมื่อสแกนผ่าน ไม่มีคำสั่งถอดรหัสให้ใช้ ตอนลงทะเบียน `kp_hello.py` สุ่ม salt แล้วให้ Hello เซ็นข้อความ challenge ที่ต่อด้วย salt นั้น ลายเซ็น RSA แบบ PKCS#1 v1.5 ได้ค่าเดิมทุกครั้งเมื่อข้อความเดิม ตอนลงทะเบียนจึงเซ็นสองรอบ ถ้าได้ค่าไม่ตรงกันจะไม่ทำต่อ

**ลายเซ็นกลายเป็นกุญแจ** ใช้ HMAC-SHA256 สร้างกุญแจเข้ารหัสและกุญแจ MAC จากลายเซ็น แล้วเข้ารหัสรหัสหลักด้วย HMAC-SHA256 แบบ counter mode ปิดท้ายด้วย HMAC tag (encrypt-then-MAC) ทั้งหมดใช้ไลบรารีมาตรฐาน

**DPAPI ห่อไฟล์อีกชั้น** ทั้งก้อนถูกห่อด้วย DPAPI ของผู้ใช้ Windows คนนั้น ถ้าคัดลอก `master.bin` ไปเครื่องอื่นหรือบัญชีอื่นก็เปิดไม่ได้

**ไฟล์แนบผ่านไฟล์ชั่วคราว** บน Windows คำสั่ง `keepassxc-cli --stdout` เขียนแบบ text mode ทำให้ข้อมูล binary เพี้ยน จึงให้ export ไฟล์แนบลงโฟลเดอร์ชั่วคราวใน `%TEMP%` อ่านเข้าหน่วยความจำ แล้วลบโฟลเดอร์ทันที

## ข้อจำกัดที่ทราบ

- ใช้ได้บน Windows เท่านั้น เพราะ Windows Hello และ DPAPI เป็น API ของ Windows
- ทุกโปรเซสใหม่ต้องสแกนใหม่ สคริปต์ที่เปิดหลายโปรเซสจะขอสแกนหลายครั้ง
- ถ้าเปลี่ยนรหัสหลัก ไฟล์ที่เก็บไว้จะใช้ไม่ได้ `kp.py` จะรู้เอง เปิดหน้าต่างให้พิมพ์รหัสแทน และบอกให้รัน `hello-enroll` ใหม่
- ระหว่างที่สคริปต์ทำงาน รหัสหลักและค่ารหัสลับที่อ่านมาจะอยู่ในหน่วยความจำของโปรเซสนั้น
- ยังไม่มีเทสต์อัตโนมัติ ตรวจด้วยมือบนโน้ตบุ๊ก Windows 11 เครื่องเดียวที่มีเครื่องสแกนลายนิ้วมือ

## สัญญาอนุญาต

[MIT](LICENSE)
