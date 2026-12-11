"""ddddocr 命令行包装: `python tools/ddddocr_cli.py <图片>` → 打印识别文本。

`python -m ddddocr` 只有 api 子命令 (起服务), 不能直接识别图片, 所以套一层。
"""
import sys

import ddddocr


def main() -> int:
    if len(sys.argv) < 2:
        print("用法: python tools/ddddocr_cli.py <图片路径>", file=sys.stderr)
        return 2
    ocr = ddddocr.DdddOcr(show_ad=False)
    with open(sys.argv[1], "rb") as handle:
        print(ocr.classification(handle.read()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
