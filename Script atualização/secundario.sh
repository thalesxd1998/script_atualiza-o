#!/usr/bin/expect

# Receber argumentos passados pelo script principal
set ip [lindex $argv 0]
set tipo_usuario [lindex $argv 1]
set opcao [lindex $argv 2]
set branch_desejada [lindex $argv 3]
set senha_ssh [lindex $argv 4]
set senha_root [lindex $argv 5]

# Conectar via SSH ao IP fornecido
spawn ssh -o StrictHostKeyChecking=no $tipo_usuario@$ip

expect {
    -re ".*assword:" {
        send "$senha_ssh\r"
        exp_continue
    }
    -re ".*Are you sure you want to continue connecting.*" {
        send "yes\r"
        exp_continue
    }
    -re ".*$ " {
        # Logado com sucesso
    }
}

# Mudar para o usuário root
send "su\r"
expect "assword:"
send "$senha_root\r"
expect "# "  ;# Espera pelo prompt do root

# Executar ações específicas com base na opção escolhida
if {$opcao eq "1"} {
    # Atualização
    send "sed -i 's/.*SetAppVar \\\"APP_BRANCH\\\".*/   SetAppVar \\\"APP_BRANCH\\\" \\\"$branch_desejada\\\"/' /data/app/appUpdate.sh\r"
    send "mt update -m\r"
    expect ":::> Update completed."
    send "sync\r"
    send "reboot\r"
} elseif {$opcao eq "2"} {
    # Reiniciar
    send "reboot\r"
}

send "exit\r"
expect eof

