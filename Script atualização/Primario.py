#!/usr/bin/env python3

from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import shlex
import subprocess
import sys
import threading
from dataclasses import dataclass

import pexpect

SUPPORT_PASSWORD = "sspprrtt@MT"
ROOT_PASSWORD = "mytapp@imx"
SCAN_PORT = 6420
SSH_CONNECT_TIMEOUT = 20
ROOT_PROMPT = r"# "
USER_PROMPT = r"[$#] "
UPDATE_TIMEOUT = 3600
REBOOT_TIMEOUT = 90
PRINT_LOCK = threading.Lock()


@dataclass
class HostResult:
    ip: str
    success: bool
    message: str


class PrefixedOutput:
    def __init__(self, ip: str) -> None:
        self.ip = ip
        self.buffer = ""

    def write(self, data: str) -> None:
        if not data:
            return

        text = (self.buffer + data).replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        self.buffer = lines.pop()

        for line in lines:
            if line.strip():
                log_ssh(self.ip, line)

    def flush(self) -> None:
        if self.buffer.strip():
            log_ssh(self.ip, self.buffer)
        self.buffer = ""


def locked_print(message: str) -> None:
    with PRINT_LOCK:
        print(message, flush=True)


def log_step(ip: str, message: str) -> None:
    locked_print(f"[{ip}] {message}")


def log_ssh(ip: str, message: str) -> None:
    locked_print(f"[{ip}][SSH] {message}")


def prompt_non_empty(message: str) -> str:
    while True:
        value = input(message).strip()
        if value:
            return value
        print("Valor invalido. Tente novamente.")


def prompt_choice(message: str, valid_choices: set[str]) -> str:
    while True:
        value = input(message).strip().lower()
        if value in valid_choices:
            return value
        print("Opcao invalida. Tente novamente.")


def network_from_input(value: str) -> str:
    candidate = value.strip()
    if not candidate:
        raise ValueError("Informe um IP ou rede valida.")

    if "/" not in candidate:
        candidate = f"{candidate}/24"

    network = ipaddress.ip_network(candidate, strict=False)
    if network.version != 4:
        raise ValueError("Somente IPv4 e suportado.")
    return str(network)


def parse_manual_hosts(value: str) -> list[str]:
    raw_hosts = value.split()
    if not raw_hosts:
        raise ValueError("Informe pelo menos um IP.")

    hosts: list[str] = []
    for raw_host in raw_hosts:
        try:
            host = ipaddress.ip_address(raw_host)
        except ValueError as exc:
            raise ValueError(f"IP invalido: {raw_host}") from exc

        if host.version != 4:
            raise ValueError(f"Somente IPv4 e suportado: {raw_host}")

        hosts.append(str(host))

    return sorted(set(hosts), key=ipaddress.ip_address)


def discover_hosts(network: str) -> list[str]:
    command = ["nmap", "-p", str(SCAN_PORT), "--open", "-oG", "-", network]

    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("nmap nao esta instalado neste ambiente.") from exc

    if result.returncode != 0:
        stderr = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"Falha ao executar o nmap: {stderr}")

    hosts: list[str] = []
    for line in result.stdout.splitlines():
        if f"{SCAN_PORT}/open" not in line:
            continue
        match = re.search(r"Host:\s+([0-9.]+)", line)
        if match:
            hosts.append(match.group(1))

    return sorted(set(hosts), key=ipaddress.ip_address)


def collect_hosts() -> list[str]:
    target_mode = prompt_choice(
        "Escolha os alvos (1 para varredura da rede, 2 para informar IPs manualmente): ",
        {"1", "2"},
    )

    if target_mode == "1":
        while True:
            try:
                network = network_from_input(
                    prompt_non_empty(
                        "Digite um IP da rede ou uma rede CIDR para varredura "
                        "(ex: 172.16.29.10 ou 172.16.29.0/24): "
                    )
                )
                break
            except ValueError as exc:
                print(f"Entrada invalida: {exc}")

        print(f"\nExecutando varredura da rede {network} na porta {SCAN_PORT}...")
        hosts = discover_hosts(network)
        if not hosts:
            raise RuntimeError(f"Nenhum host com a porta {SCAN_PORT} aberta foi encontrado.")

        print("Hosts encontrados pela varredura:")
        for host in hosts:
            print(f" - {host}")
        return hosts

    while True:
        try:
            hosts = parse_manual_hosts(
                prompt_non_empty("Digite os IPs separados por espaco: ")
            )
            break
        except ValueError as exc:
            print(f"Entrada invalida: {exc}")

    print("Hosts informados manualmente:")
    for host in hosts:
        print(f" - {host}")
    return hosts


def expect_ssh_prompt(child: pexpect.spawn, ip: str, passwords: list[str]) -> None:
    password_index = 0
    while True:
        index = child.expect(
            [
                r"Are you sure you want to continue connecting",
                r"[Pp]assword:",
                USER_PROMPT,
                r"Permission denied",
                r"Connection refused",
                r"No route to host",
                r"Connection timed out",
                r"Could not resolve hostname",
                r"Connection closed by remote host",
                pexpect.EOF,
                pexpect.TIMEOUT,
            ],
            timeout=SSH_CONNECT_TIMEOUT,
        )

        if index == 0:
            log_step(ip, "Aceitando chave SSH do host.")
            child.sendline("yes")
            continue
        if index == 1:
            if password_index >= len(passwords):
                raise RuntimeError("Falha de autenticacao SSH.")
            log_step(ip, f"Enviando senha SSH, tentativa {password_index + 1}.")
            child.sendline(passwords[password_index])
            password_index += 1
            continue
        if index == 2:
            log_step(ip, "Prompt SSH recebido.")
            return

        errors = {
            3: "Permissao negada no SSH.",
            4: "Conexao recusada.",
            5: "Sem rota para o host.",
            6: "Tempo esgotado na conexao SSH.",
            7: "Hostname invalido.",
            8: "Conexao encerrada pelo host remoto.",
            9: "Conexao encerrada antes do login.",
            10: "Timeout aguardando o prompt do SSH.",
        }
        raise RuntimeError(errors[index])


def expect_root_prompt(child: pexpect.spawn, timeout: int = 20) -> None:
    index = child.expect(
        [
            ROOT_PROMPT,
            r"su: Authentication failure",
            r"[Pp]assword:",
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=timeout,
    )

    if index == 0:
        return
    if index == 1:
        raise RuntimeError("Falha ao trocar para root.")
    if index == 2:
        raise RuntimeError("Senha de root rejeitada.")
    if index == 3:
        raise RuntimeError("Conexao encerrada ao aguardar o prompt de root.")
    raise RuntimeError("Timeout aguardando o prompt de root.")


def expect_command_prompt(
    child: pexpect.spawn,
    prompt_pattern: str,
    timeout: int = 30,
) -> None:
    index = child.expect(
        [
            prompt_pattern,
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=timeout,
    )

    if index == 0:
        return
    if index == 1:
        raise RuntimeError("Conexao encerrada ao aguardar o prompt do comando.")
    raise RuntimeError("Timeout aguardando o prompt do comando.")


def login_and_prepare_session(
    ip: str,
    user_type: str,
    tap_model: str,
) -> tuple[pexpect.spawn, PrefixedOutput, str]:
    login_passwords = [SUPPORT_PASSWORD]
    if user_type == "root":
        login_passwords = [ROOT_PASSWORD, SUPPORT_PASSWORD]

    log_step(ip, f"Abrindo SSH como {user_type}.")
    child = pexpect.spawn(
        "ssh",
        [
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            f"ConnectTimeout={SSH_CONNECT_TIMEOUT}",
            f"{user_type}@{ip}",
        ],
        encoding="utf-8",
        timeout=SSH_CONNECT_TIMEOUT,
    )
    child.delaybeforesend = 0.2
    output = PrefixedOutput(ip)
    child.logfile_read = output

    expect_ssh_prompt(child, ip, login_passwords)

    if tap_model == "mtx":
        log_step(ip, "Modelo mtx selecionado. Sessao pronta sem su/root adicional.")
        return child, output, USER_PROMPT

    if user_type == "root":
        log_step(ip, "Validando prompt de root.")
        expect_root_prompt(child)
        log_step(ip, "Sessao root pronta.")
        return child, output, ROOT_PROMPT

    log_step(ip, "Executando su - para root.")
    child.sendline("su -")
    index = child.expect(
        [
            r"[Pp]assword:",
            ROOT_PROMPT,
            r"su: Authentication failure",
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=15,
    )

    if index == 0:
        log_step(ip, "Enviando senha de root.")
        child.sendline(ROOT_PASSWORD)
        expect_root_prompt(child, timeout=15)
        log_step(ip, "Sessao root pronta.")
        return child, output, ROOT_PROMPT
    if index == 1:
        log_step(ip, "Sessao root pronta.")
        return child, output, ROOT_PROMPT
    if index == 2:
        raise RuntimeError("Falha ao executar o su para root.")
    if index == 3:
        raise RuntimeError("Conexao encerrada durante o su.")
    raise RuntimeError("Timeout durante a troca para root.")


def run_command(
    child: pexpect.spawn,
    ip: str,
    command: str,
    description: str,
    prompt_pattern: str,
    timeout: int = 30,
) -> None:
    log_step(ip, description)
    child.sendline(command)
    expect_command_prompt(child, prompt_pattern, timeout=timeout)
    log_step(ip, f"Concluido: {description}")


def build_branch_command(branch: str) -> str:
    backslash = chr(92)
    quoted = backslash + '"'
    escaped_branch = branch.replace(backslash, backslash * 2)
    escaped_branch = escaped_branch.replace("&", backslash + "&")
    escaped_branch = escaped_branch.replace("|", backslash + "|")
    escaped_branch = escaped_branch.replace("$", backslash + "$")
    escaped_branch = escaped_branch.replace("`", backslash + "`")
    escaped_branch = escaped_branch.replace('"', backslash + '"')
    return (
        f'sed -i "s|.*SetAppVar {quoted}APP_BRANCH{quoted}.*|'
        f'   SetAppVar {quoted}APP_BRANCH{quoted} {quoted}{escaped_branch}{quoted}|'
        '" /data/app/appUpdate.sh'
    )


def wait_for_update(
    child: pexpect.spawn,
    ip: str,
    prompt_pattern: str,
) -> str:
    log_step(ip, "Executando mt update -f; reboot.")
    child.sendline("mt update -f; reboot")
    update_completed = False

    while True:
        timeout = REBOOT_TIMEOUT if update_completed else UPDATE_TIMEOUT
        index = child.expect(
            [
                r":::> Update completed\.",
                r"command not found",
                prompt_pattern,
                r"Connection to .* closed",
                r"Connection closed by remote host",
                pexpect.EOF,
                pexpect.TIMEOUT,
            ],
            timeout=timeout,
        )

        if index == 0:
            update_completed = True
            log_step(ip, "Update finalizado com sucesso. Aguardando reboot.")
            continue
        if index == 1:
            raise RuntimeError("Comando mt nao encontrado no equipamento.")
        if index == 2:
            if update_completed:
                log_step(ip, "Prompt retornou apos o update; reboot nao encerrou a conexao.")
                return "Update concluido. Comando de reboot enviado."
            continue
        if index in {3, 4, 5}:
            if update_completed:
                log_step(ip, "Conexao encerrada apos update e reboot.")
                return "Update concluido. Reboot enviado."
            raise RuntimeError("Conexao encerrada antes do fim do update.")
        if update_completed:
            raise RuntimeError("Timeout aguardando o reboot apos o update.")
        raise RuntimeError("Timeout aguardando o termino do update.")


def reboot_host(child: pexpect.spawn, ip: str) -> str:
    log_step(ip, "Enviando reboot.")
    child.sendline("reboot")
    index = child.expect(
        [
            r"Connection to .* closed",
            r"Connection closed by remote host",
            pexpect.EOF,
            pexpect.TIMEOUT,
        ],
        timeout=REBOOT_TIMEOUT,
    )

    if index in {0, 1, 2}:
        log_step(ip, "Conexao encerrada apos reboot.")
        return "Reboot enviado."

    log_step(ip, "Reboot enviado, mas a desconexao nao foi observada.")
    return "Reboot enviado; a desconexao nao foi observada."


def process_host(
    ip: str,
    tap_model: str,
    user_type: str,
    option: str,
    branch: str,
) -> HostResult:
    child: pexpect.spawn | None = None
    output: PrefixedOutput | None = None
    prompt_pattern = USER_PROMPT

    try:
        log_step(ip, f"Iniciando processamento da TAP ({tap_model}).")
        child, output, prompt_pattern = login_and_prepare_session(ip, user_type, tap_model)

        if option == "1":
            if tap_model == "mtx":
                branch_command = f"mt branch {shlex.quote(branch)}"
                branch_description = f"Executando mt branch {branch}."
            else:
                branch_command = build_branch_command(branch)
                branch_description = f"Ajustando APP_BRANCH para '{branch}'."

            run_command(
                child,
                ip,
                branch_command,
                branch_description,
                prompt_pattern,
            )
            update_status = wait_for_update(child, ip, prompt_pattern)
            log_step(ip, "Fluxo de update concluido.")
            return HostResult(ip=ip, success=True, message=update_status)

        reboot_status = reboot_host(child, ip)
        log_step(ip, "Fluxo de reboot concluido.")
        return HostResult(ip=ip, success=True, message=reboot_status)
    except Exception as exc:  # noqa: BLE001
        log_step(ip, f"Falha: {exc}")
        return HostResult(ip=ip, success=False, message=str(exc))
    finally:
        if output is not None:
            output.flush()
        if child is not None and child.isalive():
            child.close(force=True)


def main() -> int:
    try:
        hosts = collect_hosts()
    except RuntimeError as exc:
        print(exc)
        return 1

    tap_model = prompt_choice(
        "Modelo da TAP (mt10x/mtx): ",
        {"mt10x", "mtx"},
    )

    user_type = prompt_choice(
        "Deseja acessar como 'root' ou 'support'? (root/support): ",
        {"root", "support"},
    )
    option = prompt_choice(
        "Escolha a opcao desejada (1 para atualizar, 2 para reiniciar): ",
        {"1", "2"},
    )

    branch = ""
    if option == "1":
        use_migrations = prompt_choice(
            "Deseja usar a branch 'v3.3.1' para todos os IPs? (s/n): ",
            {"s", "n", "y"},
        )
        if use_migrations in {"s", "y"}:
            branch = "v3.3.1"
        else:
            branch = prompt_non_empty("Digite a branch desejada para todos os IPs: ")

    max_workers = min(10, len(hosts))
    print(f"\nIniciando processamento paralelo em {len(hosts)} host(s)...\n")

    results: list[HostResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(process_host, ip, tap_model, user_type, option, branch): ip for ip in hosts
        }

        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results.append(result)
            status = "OK" if result.success else "ERRO"
            print(f"[{status}] {result.ip} - {result.message}")

    failures = [result for result in results if not result.success]
    print("\nResumo final:")
    print(f" - Total de hosts processados: {len(hosts)}")
    print(f" - Sucesso: {len(results) - len(failures)}")
    print(f" - Falhas: {len(failures)}")

    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nExecucao interrompida pelo usuario.")
        sys.exit(130)
