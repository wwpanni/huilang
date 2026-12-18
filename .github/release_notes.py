"""从标签的更新日志提取该版本正文；不把历史截图附到 Release。"""
import re
import sys


def release_notes(tag, changelog):
    if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', tag):
        raise ValueError('需要正式版本标签')
    parts = re.split(r'^## (\S+)[^\n]*$', changelog, flags=re.M)
    matches = [body for version, body in zip(parts[1::2], parts[2::2]) if version == tag]
    if len(matches) != 1:
        raise ValueError(f'更新日志必须有且只有一个 {tag} 章节')
    body = re.split(r'^### [^\n]*界面预览[^\n]*$', matches[0], maxsplit=1, flags=re.M)[0].strip()
    if not body or re.search(r'!\[|<img\b|docs/screenshots/', body, re.I):
        raise ValueError('发布说明不能为空或包含图片')
    base = f'https://github.com/wwpanni/huilang/blob/{tag}/'
    return re.sub(r'\]\((?:\./)?([\w./-]+\.md(?:#[^)]*)?)\)', rf']({base}\1)', body)


if __name__ == '__main__':
    print(release_notes(sys.argv[1], sys.stdin.read()))
