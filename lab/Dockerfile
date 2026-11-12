# CWP2SHELL lab — WordPress-backed simulation of the missing-exit() class by 0xfay
# Build:  sudo docker build -t cwp2shell-lab:1.8 /opt/CWP2SHELL/lab
# Run:    sudo docker compose -f /opt/CWP2SHELL/lab/docker-compose.yml up -d
FROM wordpress:6.7.1-php8.2-apache

# apache2-foreground already on 80; use 8080 so nothing collides with the WP 8090 lab.
RUN sed -i 's/Listen 80/Listen 8080/' /etc/apache2/ports.conf \
 && sed -i 's/:80>/:8080>/' /etc/apache2/sites-available/000-default.conf \
 && sed -i 's/AllowOverride None/AllowOverride All/' /etc/apache2/apache2.conf \
 && a2enmod rewrite >/dev/null

WORKDIR /var/www/html

# Plugin-free host-setup simulation, mirroring the CWP user-panel flow:
#   factory dashboard controller + unhardened tenant dispatcher + modules.
# Nothing below is CWP code; only the dispatch shape is reproduced.
COPY sim/ /var/www/html/cwsim/

RUN printf '%s\n' \
  '# CWP2SHELL sim routes' \
  'RewriteEngine On' \
  'RewriteRule ^labtest/index\.php$ /cwsim/site/index.php [L,QSA]' \
  'RewriteRule ^labtest/?$ /cwsim/site/index.php [L,QSA]' \
  > /var/www/html/.htaccess

# Peer service simulation: PHP-embed libs + a random public file (exfil targets)
RUN mkdir -p /var/www/html/cwsim/peer \
 && printf '<?php $DB_PASSWORD="p3erS3cret"; ?>\n' > /var/www/html/cwsim/peer/wp-config-b.php \
 && printf 'PROVISIONING_API_TOKEN=AKIA-LAB-9f31c0ffee\n' > /var/www/html/cwsim/peer/.credentials \
 && printf 'index of public files\n' > /var/www/html/cwsim/public.txt

# Superglobals order flipped (like a hardened php.ini): cookie pollutes GET first.
RUN printf '[superglobals]\nvariables_order = "ECGPS"\n' > /usr/local/etc/php/conf.d/zz-cwsim.ini

# Symptom 2 variant: when HARDENED=1 the dispatcher shape is the fixed one.
ENV CWSIM_HARDENED=0
COPY sim/entrypoint.sh /usr/local/bin/cwsim-entrypoint.sh
RUN chmod +x /usr/local/bin/cwsim-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/cwsim-entrypoint.sh"]
CMD ["apache2-foreground"]
