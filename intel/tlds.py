"""TLD tables used to tell a hostname from a file name or a stray word.

IOC sections list hostnames next to file names (`setup.exe`, `config.json`) and registrar names. A
bare token is accepted as a host only if its TLD is a known one; a defanged token (`evil[.]com`) or
a URL host is accepted for any alphabetic TLD. Names ending in a file-like suffix are rejected even
when defanged, and are reported as dropped (never silently lost). `.sh`, `.py`, `.so`, `.pl`, `.md`,
`.rs`, `.go` and `.zip` are real TLDs too, but in an IOC section they are far more often file names.
"""
from __future__ import annotations

FILE_LIKE_TLDS = frozenset("""
exe dll sys bin dat tmp zip rar 7z gz tar tgz js mjs vbs vbe ps1 bat cmd lnk doc docx xls xlsx xlsm
ppt pptx pdf txt log json xml html htm php jsp asp aspx py sh so elf apk dmg pkg msi jar class iso
img png jpg jpeg gif ico cfg ini conf yml yaml lib pdb db sql csv md sln cpp c h go rs rb pl dylib
ocx scr cab hta jse wsf vhd vhdx bak key pem crt cer pfx cs vb ts tsx jsx
""".split())

# Real country-code TLDs that are also common file extensions. Behind a registry label such as
# gov/com/org/co (portal.gov.py) they are hosts; on their own (module.py) they are file names.
AMBIGUOUS_CC_TLDS = frozenset("py so pl md rs sh go".split())
SECOND_LEVEL_LABELS = frozenset("gov com org net edu co gob mil ac".split())

KNOWN_TLDS = frozenset("""
com net org info biz io co me cc tv xyz top site online store shop club live link click app dev
cloud tech pro name mobi asia icu work space website today news life fun vip win bid loan men party
review trade date racing science download stream cam rest bar kim ink wang ltd group solutions
support services network systems digital email agency center media world zone ninja guru rocks
email chat team host page blog art design studio academy plus one best buzz city company
global digital finance money bank capital fund investments exchange trading
ru cn us uk de fr jp kr br in au ca it es nl se no fi dk ch at be cz ro ua tr ir il hk tw sg id vn
th my ph mx ar cl pe za ng ke eg sa ae pk bd lk kz by lt lv ee hu bg gr pt ie sk si hr ge am az uz
kg tj tm mn np af iq sy ye ly tn dz ma gh tz ug et sn ci cm cd zm zw mz ao nz fj pg cu ve ec bo
uy pa cr gt hn ni sv do jm tt bs bb hn eu su gov edu mil int tk ml ga cf gq to ws nu fm ly pw la vc
sc ac gg je im
""".split()) - FILE_LIKE_TLDS
