# CWP2SHELL lab — variant matrix
#
# Name        image                     port  CWSIM_HARDENED  CWSIM_API_HARDENED  CWSIM_SITEAUTH
# ----------  ------------------------  ----  --------------  ------------------  --------------
# v18         cwp2shell-lab:1.8         8080  0               0                   0     <- primary (CWP 1.8 shape)
# v116        cwp2shell-lab:1.16        8081  0               0                   0     <- 1.16: dispatcher fixed? keep 0 = "1.16-shaped" partially hardened
# hardened    cwp2shell-lab:1.8         8082  1               1                   0     <- fully fixed: every exploit must fail cleanly
# crossauth   cwp2shell-lab:1.8         8083  0               0                   1     <- symptom 1: cross-vhost session marker honoured
#
# Refresh:
#   sudo docker compose -f /opt/CWP2SHELL/lab/docker-compose.yml down -v
#   sudo docker compose -f /opt/CWP2SHELL/lab/docker-compose.yml up -d --build
