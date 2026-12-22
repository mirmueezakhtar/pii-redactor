# pii-redactor

![tests](https://github.com/mirmueezakhtar/pii-redactor/actions/workflows/tests.yml/badge.svg)

People paste customer chats, CVs and support tickets into ChatGPT without thinking about the phone numbers and ID cards inside. This tool takes those out first, and can put them back into the answer afterwards. It runs on your machine and has no dependencies.

Most redaction libraries are built around US formats. This one also knows the ones used every day in Pakistan: CNIC, 03xx and +92 mobile numbers, landlines like 051-2345678, PK IBANs and addresses like "House 12, Street 4, Sector F-10".

```
$ cat demo.txt
Hi, my name is Ahmed Raza, CNIC 35202-1234567-1.
Call 0300-1234567 or mail ahmed@example.com about card 4111 1111 1111 1111.

$ pii-redactor redact demo.txt
Hi, my name is [NAME], CNIC [CNIC].
Call [PHONE] or mail [EMAIL] about card [CARD].
```

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/pii-redactor
```

## Four modes

| Mode | Result for `ahmed@example.com` | Use it when |
|---|---|---|
| `mask` | `[EMAIL]` | you never need the value again |
| `token` | `[EMAIL_1]` | you want to restore the LLM's answer later |
| `hash` | `[EMAIL:7788e4dc53]` | you need to see that two rows are the same person |
| `fake` | `user7541@example.com` | the text must still look natural |

`hash` and `fake` use a salt (`--salt` or the `PII_SALT` variable). Without a secret salt, a phone number can be guessed from its hash by trying all numbers, so set one.

## Send to an LLM and restore the answer

```bash
pii-redactor redact ticket.txt -m token --vault map.json > safe.txt
# paste safe.txt into the LLM, save its reply as reply.txt
pii-redactor restore reply.txt --vault map.json
```

The same from Python:

```python
from pii_redactor import Vault, redact

vault = Vault()
clean, found = redact("Mail ali@example.pk about the refund", "token", vault=vault)
reply = ask_llm(clean)          # "I wrote to [EMAIL_1]"
print(vault.restore(reply))     # "I wrote to ali@example.pk"
```

Models sometimes change the token a little. `[email 1]` and `EMAIL_1` are restored too. The vault file contains the real values, so it is created readable only by you. Delete it when you are done.

## Check files

```bash
pii-redactor scan export.csv          # lists kind and line, exit code 1 if anything is found
pii-redactor scan export.csv --show   # with the values
pii-redactor scan notes.txt --kinds CNIC,PHONE --json
```

## HTTP API

```bash
pii-redactor serve --port 8080
curl -s localhost:8080/redact -d '{"text": "call 0300-1234567", "mode": "token"}'
```

`POST /redact` takes `text`, `mode`, `kinds`, `allow`. In token mode the reply contains the token map and the server keeps nothing. `POST /restore` takes `text` and `tokens`. It listens on localhost only and has no login, so do not expose it to the internet.

## What it finds

`EMAIL`, `PHONE`, `CNIC`, `CARD` (Luhn check), `IBAN` (mod 97 check), `IP`, `API_KEY` (OpenAI, Anthropic, GitHub, AWS, Google, Slack, Stripe, JWT), `PRIVATE_KEY`, `PASSWORD`, `DOB`, `ADDRESS`, `NAME`.

The checksums matter: a random 16 digit order number is not reported as a card.

## How good is it

`python evaluation/evaluate.py` runs it on 44 hand written lines: 31 items to find, and 20 lines with nothing in them:

```
kind       precision  recall  count
...
ALL             0.97    1.00     31
```

Be careful with that number. The set is small and the rules were written while looking at it, so real text will score lower, mostly for names and addresses. The one known mistake is `Version 1.2.3.4`, which looks exactly like an IP address.

## Limitations

- Names are found through clues: a title (`Dr. Imran`), or words like "my name is", "Regards," or "Customer:". A name without a clue ("Saad Ahmed did not reply") is missed, because finding it needs a language model. If names are critical, use [Presidio](https://github.com/microsoft/presidio) with a NER model.
- English and Roman text only. Names in Urdu script are not found.
- Redaction lowers the risk, it does not make data anonymous. "The only female surgeon in Haripur" has no pattern to match.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

One test fails if precision or recall on the labeled set drops below 0.95.

## License

MIT
