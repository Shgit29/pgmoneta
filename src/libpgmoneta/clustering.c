/*
 * Copyright (C) 2026 The pgmoneta community
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this list
 * of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this
 * list of conditions and the following disclaimer in the documentation and/or other
 * materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its contributors may
 * be used to endorse or promote products derived from this software without specific
 * prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
 * THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
 * TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/* pgmoneta */
#include <art.h>
#include <backup.h>
#include <clustering.h>
#include <info.h>
#include <logging.h>
#include <json.h>
#include <pgmoneta.h>
#include <utils.h>

/* system */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static bool
dns_character(char character)
{
   return (character >= 'a' && character <= 'z') ||
          (character >= 'A' && character <= 'Z') ||
          (character >= '0' && character <= '9');
}

static bool
valid_dns_name(const char* name, size_t size)
{
   size_t width = 0;

   if (size == 0 || size > CLUSTERING_NAME_MAX)
   {
      return false;
   }

   for (size_t i = 0; i < size; i++)
   {
      char character = name[i];

      if (character == '.')
      {
         if (width == 0 || !dns_character(name[i - 1]))
         {
            return false;
         }
         width = 0;
         continue;
      }

      if (++width > 63 || (!dns_character(character) && (character != '-' || width == 1)))
      {
         return false;
      }
   }

   return width != 0 && dns_character(name[size - 1]);
}

int
pgmoneta_clustering_parse_peer(const char* value, struct clustering_peer* peer)
{
   struct clustering_peer parsed = {0};
   struct in6_addr ip6;
   const char *endpoint, *separator, *address, *address_end, *port;
   size_t identity_size, address_size;
   unsigned int port_number = 0;

   if (value == NULL || peer == NULL ||
       strnlen(value, sizeof(parsed.identity) + sizeof(parsed.host) + 9) >=
          sizeof(parsed.identity) + sizeof(parsed.host) + 9)
   {
      return 1;
   }

   separator = strchr(value, '@');
   if (separator == NULL)
   {
      return 1;
   }

   identity_size = separator - value;
   if (!valid_dns_name(value, identity_size))
   {
      return 1;
   }

   for (size_t i = 0; i < identity_size; i++)
   {
      char character = value[i];
      parsed.identity[i] = character >= 'A' && character <= 'Z' ? character - 'A' + 'a' : character;
   }

   endpoint = separator + 1;
   if (*endpoint == '[')
   {
      address = endpoint + 1;
      address_end = strchr(address, ']');
      if (address_end == NULL || address_end[1] != ':')
      {
         return 1;
      }
      port = address_end + 2;
   }
   else
   {
      address = endpoint;
      address_end = strchr(address, ':');
      if (address_end == NULL || !valid_dns_name(address, address_end - address))
      {
         return 1;
      }
      port = address_end + 1;
   }

   address_size = address_end - address;
   if (address_size >= sizeof(parsed.host))
   {
      return 1;
   }
   memcpy(parsed.host, address, address_size);
   if (*endpoint == '[' && inet_pton(AF_INET6, parsed.host, &ip6) != 1)
   {
      return 1;
   }

   if (*port == '\0')
   {
      return 1;
   }
   for (size_t i = 0; port[i] != '\0'; i++)
   {
      if (i == 5 || port[i] < '0' || port[i] > '9')
      {
         return 1;
      }
      port_number = port_number * 10 + (unsigned int)(port[i] - '0');
   }
   if (port_number == 0 || port_number > UINT16_MAX)
   {
      return 1;
   }

   parsed.port = (uint16_t)port_number;
   *peer = parsed;
   return 0;
}

#define CLUSTER_CERTIFICATE_FLAGS (X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT)
#define CLUSTER_HEADER_SIZE       12
#define CLUSTER_MAX_PAYLOAD       65536
#define CLUSTER_PROTOCOL_VERSION  1
#define CLUSTER_GET_SERVERS       1
#define CLUSTER_GET_BACKUPS       2
#define CLUSTER_GET_MANIFEST      3
#define CLUSTER_GET_ENTRY         4
#define CLUSTER_DATA              3
#define CLUSTER_MAX_REQUEST       1024
#define CLUSTER_MAX_BACKUPS       256
#define CLUSTER_LABEL_LENGTH      14
#define CLUSTER_REQUEST           1
#define CLUSTER_RESPONSE          2
#define CLUSTER_TIMEOUT_MS        10000

static const unsigned char cluster_magic[4] = {'P', 'G', 'M', 'C'};

int
pgmoneta_clustering_validate(struct main_configuration* config)
{
   struct clustering_configuration* cluster = &config->cluster;

   if (cluster->invalid)
   {
      return 1;
   }
   if (cluster->port == 0)
   {
      return 0;
   }

   if (!valid_dns_name(cluster->identity, strlen(cluster->identity)) ||
       cluster->number_of_peers == 0 || config->cluster_ca_file[0] == '\0' ||
       config->tls_cert_file[0] == '\0' || config->tls_key_file[0] == '\0')
   {
      return 1;
   }

   for (int i = 0; i < cluster->number_of_peers; i++)
   {
      struct clustering_peer* peer = &cluster->peers[i];

      if (strcasecmp(cluster->identity, peer->identity) == 0)
      {
         return 1;
      }
      for (int j = 0; j < i; j++)
      {
         if (strcmp(peer->identity, cluster->peers[j].identity) == 0 ||
             (peer->port == cluster->peers[j].port && strcasecmp(peer->host, cluster->peers[j].host) == 0))
         {
            return 1;
         }
      }
   }

   for (int i = 0; i < config->common.number_of_servers; i++)
   {
      for (int j = 0; j < i; j++)
      {
         if ((config->common.servers[i].cluster_enabled || config->common.servers[j].cluster_enabled) &&
             strcmp(config->common.servers[i].name, config->common.servers[j].name) == 0)
         {
            return 1;
         }
      }
   }

   return 0;
}

static int
create_tls_context(struct main_configuration* config, bool incoming, SSL_CTX** context)
{
   SSL_CTX* ctx = SSL_CTX_new(incoming ? TLS_server_method() : TLS_client_method());
   *context = NULL;

   if (ctx == NULL ||
       SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
       SSL_CTX_load_verify_locations(ctx, config->cluster_ca_file, NULL) != 1 ||
       SSL_CTX_use_certificate_chain_file(ctx, config->tls_cert_file) != 1 ||
       SSL_CTX_use_PrivateKey_file(ctx, config->tls_key_file, SSL_FILETYPE_PEM) != 1 ||
       SSL_CTX_check_private_key(ctx) != 1 ||
       X509_check_host(SSL_CTX_get0_certificate(ctx), config->cluster.identity, 0, CLUSTER_CERTIFICATE_FLAGS, NULL) != 1)
   {
      SSL_CTX_free(ctx);
      return 1;
   }

   SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | (incoming ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);
   SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
   SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
   *context = ctx;
   return 0;
}

int
pgmoneta_clustering_context(struct main_configuration* config, SSL_CTX** context)
{
   return create_tls_context(config, true, context);
}

static bool
authorized_peer(SSL* session, struct clustering_configuration* cluster)
{
   X509* certificate = SSL_get_peer_certificate(session);
   int matches = 0;

   if (certificate == NULL || SSL_get_verify_result(session) != X509_V_OK)
   {
      X509_free(certificate);
      return false;
   }

   for (int i = 0; i < cluster->number_of_peers; i++)
   {
      if (X509_check_host(certificate, cluster->peers[i].identity, 0, CLUSTER_CERTIFICATE_FLAGS, NULL) == 1)
      {
         matches++;
      }
   }
   X509_free(certificate);
   return matches == 1;
}

static int64_t
monotonic_milliseconds(void)
{
   struct timespec now;
   if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
   {
      return -1;
   }
   return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int
wait_for_tls(SSL* session, int status, int64_t deadline)
{
   int error = SSL_get_error(session, status);
   struct pollfd descriptor = {.fd = SSL_get_fd(session)};
   int64_t now;
   int result;

   if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
   {
      return 1;
   }

   descriptor.events = error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
   do
   {
      now = monotonic_milliseconds();
      if (now < 0 || now >= deadline)
      {
         return 1;
      }
      result = poll(&descriptor, 1, (int)(deadline - now));
   }
   while (result < 0 && errno == EINTR);

   return result > 0 ? 0 : 1;
}

static int
handshake(SSL* session, bool incoming, int64_t deadline)
{
   if (incoming)
   {
      SSL_set_accept_state(session);
   }
   else
   {
      SSL_set_connect_state(session);
   }

   for (;;)
   {
      int status;
      int64_t now = monotonic_milliseconds();

      if (now < 0 || now >= deadline)
      {
         return 1;
      }
      ERR_clear_error();
      status = SSL_do_handshake(session);
      if (status == 1)
      {
         return 0;
      }
      if (wait_for_tls(session, status, deadline))
      {
         return 1;
      }
   }
}

static int
transfer(SSL* session, bool write, char* buffer, size_t size, int64_t deadline)
{
   size_t offset = 0;
   while (offset < size)
   {
      size_t count = 0;
      int64_t now = monotonic_milliseconds();
      int status;

      if (now < 0 || now >= deadline)
      {
         return 1;
      }

      ERR_clear_error();
      if (write)
      {
         status = SSL_write_ex(session, buffer + offset, size - offset, &count);
      }
      else
      {
         status = SSL_read_ex(session, buffer + offset, size - offset, &count);
      }
      if (status == 1)
      {
         offset += count;
      }
      else if (wait_for_tls(session, status, deadline))
      {
         return 1;
      }
   }
   return 0;
}

static int
make_inventory(struct json** response, struct json** items)
{
   if (pgmoneta_json_create(response) || pgmoneta_json_create(items) ||
       pgmoneta_deque_create(false, (struct deque**)&(*items)->elements))
   {
      return 1;
   }
   (*items)->type = JSONArray;
   return 0;
}

static char*
server_inventory(struct main_configuration* config)
{
   struct json* response = NULL;
   struct json* servers = NULL;
   char* result = NULL;

   if (make_inventory(&response, &servers) ||
       pgmoneta_json_put(response, "Id", (uintptr_t)config->cluster.identity, ValueString))
   {
      goto done;
   }

   for (int i = 0; i < config->common.number_of_servers; i++)
   {
      struct server* server = &config->common.servers[i];
      if (server->cluster_enabled && pgmoneta_json_append(servers, (uintptr_t)server->name, ValueString))
      {
         goto done;
      }
   }

   if (pgmoneta_json_put(response, "Servers", (uintptr_t)servers, ValueJSON))
   {
      goto done;
   }
   servers = NULL;
   result = pgmoneta_json_to_string(response, FORMAT_JSON, NULL, 0);

done:
   pgmoneta_json_destroy(servers);
   pgmoneta_json_destroy(response);
   return result;
}

static bool
valid_label(const char* label)
{
   return strlen(label) == CLUSTER_LABEL_LENGTH && strspn(label, "0123456789") == CLUSTER_LABEL_LENGTH;
}

static int
find_enabled_server(struct main_configuration* config, char* name)
{
   for (int i = 0; i < config->common.number_of_servers; i++)
   {
      struct server* server = &config->common.servers[i];
      if (server->cluster_enabled && strcmp(server->name, name) == 0)
      {
         return i;
      }
   }
   return -1;
}

static int
load_inventory_item(int directory, char* root, char* label, struct backup** backup)
{
   char relative[CLUSTER_LABEL_LENGTH + sizeof("/backup.sha512")];
   char marker[CLUSTER_LABEL_LENGTH + sizeof(BACKUP_INCOMPLETE_SUFFIX)];
   char* info_path = NULL;
   struct stat details;
   int status = 1;

   *backup = NULL;

   if (fstatat(directory, label, &details, AT_SYMLINK_NOFOLLOW) != 0)
   {
      return 1;
   }
   if (!S_ISDIR(details.st_mode))
   {
      return 0;
   }

   snprintf(marker, sizeof(marker), "%s%s", label, BACKUP_INCOMPLETE_SUFFIX);
   if (fstatat(directory, marker, &details, AT_SYMLINK_NOFOLLOW) == 0)
   {
      return 0;
   }
   if (errno != ENOENT)
   {
      return 1;
   }

   snprintf(relative, sizeof(relative), "%s/backup.info", label);
   if (fstatat(directory, relative, &details, AT_SYMLINK_NOFOLLOW) != 0)
   {
      return errno == ENOENT ? 0 : 1;
   }
   if (!S_ISREG(details.st_mode))
   {
      return 1;
   }

   info_path = pgmoneta_format_and_append(NULL, "%s%s", root, relative);
   if (info_path == NULL || pgmoneta_load_info_file(info_path, backup))
   {
      goto done;
   }

   if ((*backup)->valid != VALID_TRUE)
   {
      free(*backup);
      *backup = NULL;
      status = 0;
      goto done;
   }
   if (strcmp((*backup)->label, label) != 0 ||
       ((*backup)->type != TYPE_FULL &&
        ((*backup)->type != TYPE_INCREMENTAL || !valid_label((*backup)->parent_label))))
   {
      goto done;
   }

   snprintf(relative, sizeof(relative), "%s/backup.sha512", label);
   if (fstatat(directory, relative, &details, AT_SYMLINK_NOFOLLOW) != 0)
   {
      if (errno == ENOENT)
      {
         free(*backup);
         *backup = NULL;
         status = 0;
      }
      goto done;
   }
   if (S_ISREG(details.st_mode))
   {
      status = 0;
   }

done:
   free(info_path);
   if (status != 0)
   {
      free(*backup);
      *backup = NULL;
   }
   return status;
}

static int
append_backup(struct json* backups, struct backup* backup)
{
   struct json* item = NULL;
   if (pgmoneta_json_create(&item) ||
       pgmoneta_json_put(item, "Label", (uintptr_t)backup->label, ValueString) ||
       pgmoneta_json_put(item, "Parent", (uintptr_t)backup->parent_label, ValueString) ||
       pgmoneta_json_put(item, "Type", (uintptr_t)backup->type, ValueInt32) ||
       pgmoneta_json_put(item, "Compression", (uintptr_t)backup->compression, ValueInt32) ||
       pgmoneta_json_put(item, "Encryption", (uintptr_t)backup->encryption, ValueInt32) ||
       pgmoneta_json_append(backups, (uintptr_t)item, ValueJSON))
   {
      pgmoneta_json_destroy(item);
      return 1;
   }
   return 0;
}

static char*
backup_inventory(struct main_configuration* config, char* request)
{
   const char* error = "{\"Error\":\"Invalid clustering request\"}";
   struct json* input = NULL;
   struct json* response = NULL;
   struct json* items = NULL;
   struct dirent* entry;
   DIR* directory = NULL;
   char* root = NULL;
   char* name = NULL;
   char* result = NULL;
   enum value_type type;
   bool active = false;
   bool locked = false;
   int server = -1;
   size_t count = 0;

   if (pgmoneta_json_parse_string(request, &input) || (input->type != JSONItem || ((struct art*)input->elements)->size != 1))
   {
      goto done;
   }
   name = (char*)pgmoneta_json_get_typed(input, "Server", &type);
   if (type != ValueString || name == NULL || *name == '\0')
   {
      goto done;
   }

   server = find_enabled_server(config, name);
   if (server < 0)
   {
      error = "{\"Error\":\"Unknown or disabled clustering server\"}";
      goto done;
   }
   if (!atomic_compare_exchange_strong(&config->common.servers[server].repository, &active, true))
   {
      error = "{\"Error\":\"Clustering repository is busy\"}";
      goto done;
   }
   locked = true;
   config->common.servers[server].repository_pid = getpid();

   error = "{\"Error\":\"Could not scan clustering repository\"}";
   root = pgmoneta_get_server_backup(server);
   if (root == NULL || (directory = opendir(root)) == NULL || make_inventory(&response, &items))
   {
      goto done;
   }

   for (;;)
   {
      struct backup* backup = NULL;

      errno = 0;
      entry = readdir(directory);
      if (entry == NULL)
      {
         if (errno != 0)
         {
            goto done;
         }
         break;
      }
      if (!valid_label(entry->d_name))
      {
         continue;
      }
      if (load_inventory_item(dirfd(directory), root, entry->d_name, &backup))
      {
         goto done;
      }
      if (backup == NULL)
      {
         continue;
      }

      if (count == CLUSTER_MAX_BACKUPS)
      {
         error = "{\"Error\":\"Clustering inventory exceeds the backup limit\"}";
         free(backup);
         goto done;
      }
      if (append_backup(items, backup))
      {
         free(backup);
         goto done;
      }
      free(backup);
      count++;
   }

   if (pgmoneta_json_put(response, "Server", (uintptr_t)name, ValueString) ||
       pgmoneta_json_put(response, "Backups", (uintptr_t)items, ValueJSON))
   {
      goto done;
   }
   items = NULL;
   result = pgmoneta_json_to_string(response, FORMAT_JSON, NULL, 0);

done:
   if (directory != NULL)
   {
      closedir(directory);
   }
   if (locked)
   {
      config->common.servers[server].repository_pid = 0;
      atomic_store(&config->common.servers[server].repository, false);
   }
   free(root);
   pgmoneta_json_destroy(input);
   pgmoneta_json_destroy(items);
   pgmoneta_json_destroy(response);
   return result != NULL ? result : strdup(error);
}

static const char*
manifest_path(const char* kind)
{
   if (strcmp(kind, "hashes") == 0)
   {
      return "backup.sha512";
   }
   if (strcmp(kind, "files") == 0)
   {
      return "data/backup.manifest";
   }
   if (strcmp(kind, "postgresql") == 0)
   {
      return "data/backup_manifest";
   }
   return NULL;
}

static char*
get_string(struct json* input, char* key)
{
   enum value_type type;
   char* result = (char*)pgmoneta_json_get_typed(input, key, &type);
   return type == ValueString && result != NULL && *result != '\0' ? result : NULL;
}

static int
open_entry_parent(int directory, char* relative, char** name)
{
   char* component = relative;
   int parent = dup(directory);

   if (parent < 0)
   {
      return -1;
   }

   for (;;)
   {
      char* separator = strchr(component, '/');
      int child;

      if (separator != NULL)
      {
         *separator = '\0';
      }
      if (*component == '\0' || strcmp(component, ".") == 0 || strcmp(component, "..") == 0)
      {
         break;
      }
      if (separator == NULL)
      {
         *name = component;
         return parent;
      }
      child = openat(parent, component, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
      close(parent);
      if (child < 0)
      {
         return -1;
      }
      parent = child;
      component = separator + 1;
   }
   close(parent);
   return -1;
}

static char*
resolve_backup_link(char* root, char* label, const char* path)
{
   char* base = pgmoneta_format_and_append(NULL, "%s%s", root, label);
   char* target = pgmoneta_format_and_append(NULL, "%s%s/%s", root, label, path);
   char* resolved_base = NULL;
   char* resolved_target = NULL;
   char* result = NULL;
   size_t length;

   if (base == NULL || target == NULL ||
       (resolved_base = realpath(base, NULL)) == NULL ||
       (resolved_target = realpath(target, NULL)) == NULL)
   {
      goto done;
   }
   length = strlen(resolved_base);
   if (strncmp(resolved_base, resolved_target, length) == 0 &&
       resolved_target[length] == '/' && resolved_target[length + 1] != '\0')
   {
      result = strdup(resolved_target + length + 1);
   }

done:
   free(base);
   free(target);
   free(resolved_base);
   free(resolved_target);
   return result;
}

static char*
read_backup_entry(struct main_configuration* config, char* request, bool manifest, char** bytes, size_t* length)
{
   const char* error = "{\"Error\":\"Invalid clustering backup entry request\"}";
   const char* path;
   struct backup* backup = NULL;
   struct json* input = NULL;
   struct json* response = NULL;
   struct stat details;
   char* name;
   char* label;
   char* kind;
   char* entry_name = NULL;
   char relative[MAX_PATH];
   char* root = NULL;
   char* link = NULL;
   char* data = NULL;
   char* result = NULL;
   enum value_type type;
   int64_t offset;
   int server = -1;
   int directory = -1;
   int backup_dir = -1;
   int parent = -1;
   int fd = -1;
   bool active = false;
   bool locked = false;
   size_t count;

   if (pgmoneta_json_parse_string(request, &input) ||
       input->type != JSONItem || ((struct art*)input->elements)->size != 4)
   {
      goto done;
   }
   name = get_string(input, "Server");
   label = get_string(input, "Label");
   kind = get_string(input, manifest ? "Kind" : "Path");
   offset = (int64_t)pgmoneta_json_get_typed(input, "Offset", &type);
   if (name == NULL || label == NULL || !valid_label(label) || kind == NULL ||
       (path = manifest ? manifest_path(kind) : kind) == NULL || strlen(path) >= sizeof(relative) ||
       type != ValueInt64 || offset < 0)
   {
      goto done;
   }

   server = find_enabled_server(config, name);
   if (server < 0)
   {
      error = "{\"Error\":\"Unknown or disabled clustering server\"}";
      goto done;
   }
   if (!atomic_compare_exchange_strong(&config->common.servers[server].repository, &active, true))
   {
      error = "{\"Error\":\"Clustering repository is busy\"}";
      goto done;
   }
   locked = true;
   config->common.servers[server].repository_pid = getpid();

   error = "{\"Error\":\"Could not read a local entry for a completed backup\"}";
   root = pgmoneta_get_server_backup(server);
   if (root == NULL || (directory = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0 ||
       load_inventory_item(directory, root, label, &backup) || backup == NULL)
   {
      goto done;
   }
   backup_dir = openat(directory, label, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
   if (backup_dir < 0)
   {
      goto done;
   }

   strcpy(relative, path);
   parent = open_entry_parent(backup_dir, relative, &entry_name);
   if (parent < 0 || fstatat(parent, entry_name, &details, AT_SYMLINK_NOFOLLOW) != 0)
   {
      goto done;
   }

   if (!manifest && !S_ISREG(details.st_mode))
   {
      if (offset != 0 || pgmoneta_json_create(&response))
      {
         goto done;
      }

      if (S_ISDIR(details.st_mode))
      {
         if (pgmoneta_json_put(response, "Directory", true, ValueBool))
         {
            goto done;
         }
      }
      else if (S_ISLNK(details.st_mode))
      {
         link = resolve_backup_link(root, label, path);
         if (link == NULL || pgmoneta_json_put(response, "Link", (uintptr_t)link, ValueString))
         {
            goto done;
         }
      }
      else
      {
         goto done;
      }

      result = pgmoneta_json_to_string(response, FORMAT_JSON_COMPACT, NULL, 0);
      goto done;
   }

   fd = openat(parent, entry_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
   if (fd < 0 || fstat(fd, &details) != 0 || !S_ISREG(details.st_mode) || offset > details.st_size)
   {
      goto done;
   }

   count = (size_t)MIN(details.st_size - offset, CLUSTER_MAX_PAYLOAD);
   if (count > 0)
   {
      size_t position = 0;
      data = malloc(count);
      if (data == NULL)
      {
         goto done;
      }

      while (position < count)
      {
         ssize_t received = pread(fd, data + position, count - position, (off_t)(offset + position));
         if (received < 0 && errno == EINTR)
         {
            continue;
         }
         if (received <= 0)
         {
            goto done;
         }
         position += (size_t)received;
      }
   }

   if (pgmoneta_json_create(&response) ||
       pgmoneta_json_put(response, "Bytes", (uintptr_t)count, ValueUInt64) ||
       pgmoneta_json_put(response, "Offset", (uintptr_t)offset, ValueUInt64) ||
       pgmoneta_json_put(response, "Size", (uintptr_t)details.st_size, ValueUInt64))
   {
      goto done;
   }

   result = pgmoneta_json_to_string(response, FORMAT_JSON_COMPACT, NULL, 0);
   if (result != NULL)
   {
      *bytes = data;
      *length = count;
      data = NULL;
   }

done:
   if (fd >= 0)
   {
      close(fd);
   }
   if (parent >= 0)
   {
      close(parent);
   }
   if (backup_dir >= 0)
   {
      close(backup_dir);
   }
   if (directory >= 0)
   {
      close(directory);
   }
   if (locked)
   {
      config->common.servers[server].repository_pid = 0;
      atomic_store(&config->common.servers[server].repository, false);
   }
   free(link);
   free(backup);
   free(root);
   free(data);
   pgmoneta_json_destroy(response);
   pgmoneta_json_destroy(input);
   return result != NULL ? result : strdup(error);
}

int
pgmoneta_clustering_serve(SSL_CTX* context, int fd)
{
   struct main_configuration* config = (struct main_configuration*)shmem;
   char header[CLUSTER_HEADER_SIZE];
   char request[CLUSTER_MAX_REQUEST + 1];
   char* response = NULL;
   char* payload = NULL;
   char* bytes = NULL;
   size_t length = 0;
   SSL* session = NULL;
   int64_t deadline = monotonic_milliseconds();
   int flags;
   int result = 1;
   size_t size;

   if (deadline < 0)
   {
      return 1;
   }
   deadline += CLUSTER_TIMEOUT_MS;
   flags = fcntl(fd, F_GETFL, 0);
   if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
   {
      goto done;
   }

   session = SSL_new(context);
   if (session == NULL || SSL_set_fd(session, fd) != 1)
   {
      goto done;
   }

   if (handshake(session, true, deadline) ||
       !authorized_peer(session, &config->cluster) ||
       transfer(session, false, header, sizeof(header), deadline) ||
       memcmp(header, cluster_magic, sizeof(cluster_magic)) != 0 ||
       header[7] != CLUSTER_REQUEST)
   {
      goto done;
   }

   size = pgmoneta_read_uint32(header + 8);
   if (size > CLUSTER_MAX_REQUEST)
   {
      goto done;
   }
   if (pgmoneta_read_uint16(header + 4) != CLUSTER_PROTOCOL_VERSION)
   {
      payload = "{\"Error\":\"Unsupported clustering protocol version\"}";
   }
   else if (header[6] != CLUSTER_GET_SERVERS && header[6] != CLUSTER_GET_BACKUPS && header[6] != CLUSTER_GET_MANIFEST && header[6] != CLUSTER_GET_ENTRY)
   {
      payload = "{\"Error\":\"Unknown clustering command\"}";
   }
   else if (size == 0 || transfer(session, false, request, size, deadline) ||
            memchr(request, '\0', size) != NULL)
   {
      payload = "{\"Error\":\"Invalid clustering request\"}";
   }
   else if (header[6] == CLUSTER_GET_BACKUPS)
   {
      request[size] = '\0';
      response = backup_inventory(config, request);
      payload = response != NULL ? response : "{\"Error\":\"Could not list clustering backups\"}";
   }
   else if (header[6] == CLUSTER_GET_MANIFEST || header[6] == CLUSTER_GET_ENTRY)
   {
      request[size] = '\0';
      response = read_backup_entry(config, request, header[6] == CLUSTER_GET_MANIFEST, &bytes, &length);
      payload = response != NULL ? response : "{\"Error\":\"Could not read clustering backup entry\"}";
   }
   else if (size == 2 && memcmp(request, "{}", 2) == 0)
   {
      response = server_inventory(config);
      payload = response != NULL ? response : "{\"Error\":\"Could not list clustering servers\"}";
   }
   else
   {
      payload = "{\"Error\":\"Invalid clustering request\"}";
   }

   size = strlen(payload);
   if (size > CLUSTER_MAX_PAYLOAD)
   {
      payload = "{\"Error\":\"Clustering response exceeds the size limit\"}";
      size = strlen(payload);
      length = 0;
   }
   pgmoneta_write_uint16(header + 4, CLUSTER_PROTOCOL_VERSION);
   header[7] = CLUSTER_RESPONSE;
   pgmoneta_write_uint32(header + 8, (uint32_t)size);
   if (!transfer(session, true, header, sizeof(header), deadline) &&
       !transfer(session, true, payload, size, deadline))
   {
      if (length > 0)
      {
         header[7] = CLUSTER_DATA;
         pgmoneta_write_uint32(header + 8, (uint32_t)length);
         if (transfer(session, true, header, sizeof(header), deadline) ||
             transfer(session, true, bytes, length, deadline))
         {
            goto done;
         }
      }
      SSL_shutdown(session);
      result = 0;
   }

done:
   free(response);
   free(bytes);
   SSL_free(session);
   return result;
}

struct advertised_scope
{
   const char* owner;
   char name[MISC_LENGTH];
};

static int
connect_peer(struct clustering_peer* peer, int64_t deadline)
{
   struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
   struct addrinfo* addresses = NULL;
   char service[6];
   int fd = -1;

   snprintf(service, sizeof(service), "%u", peer->port);
   if (getaddrinfo(peer->host, service, &hints, &addresses) != 0)
   {
      return -1;
   }

   for (struct addrinfo* address = addresses; address != NULL; address = address->ai_next)
   {
      int flags;
      int64_t now = monotonic_milliseconds();

      if (now < 0 || now >= deadline)
      {
         break;
      }
      fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
      if (fd < 0)
      {
         continue;
      }

      flags = fcntl(fd, F_GETFL, 0);
      if (flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0)
      {
         int status = connect(fd, address->ai_addr, address->ai_addrlen);
         if (status == 0)
         {
            break;
         }
         if (errno == EINPROGRESS)
         {
            struct pollfd descriptor = {.fd = fd, .events = POLLOUT};
            int error;
            socklen_t length = sizeof(error);

            if (poll(&descriptor, 1, (int)(deadline - now)) > 0 &&
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0)
            {
               break;
            }
         }
      }
      close(fd);
      fd = -1;
   }
   freeaddrinfo(addresses);
   return fd;
}

static int
read_peer_scopes(SSL_CTX* context, struct clustering_peer* peer, struct advertised_scope* scopes, size_t* count)
{
   char header[CLUSTER_HEADER_SIZE] = {'P', 'G', 'M', 'C', 0, CLUSTER_PROTOCOL_VERSION, CLUSTER_GET_SERVERS, CLUSTER_REQUEST};
   char request[] = "{}";
   char* payload = NULL;
   SSL* session = NULL;
   struct json* response = NULL;
   struct json* servers;
   struct json_iterator* iterator = NULL;
   enum value_type type;
   int64_t deadline = monotonic_milliseconds();
   uint32_t size;
   size_t received = 0;
   char* identity;
   int fd = -1;
   int status = 1;

   *count = 0;
   if (deadline < 0)
   {
      goto done;
   }
   deadline += CLUSTER_TIMEOUT_MS;
   fd = connect_peer(peer, deadline);
   if (fd < 0)
   {
      goto done;
   }
   session = SSL_new(context);
   if (session == NULL || SSL_set_fd(session, fd) != 1)
   {
      goto done;
   }
   SSL_set_hostflags(session, CLUSTER_CERTIFICATE_FLAGS);
   if (SSL_set1_host(session, peer->identity) != 1 ||
       SSL_set_tlsext_host_name(session, peer->identity) != 1 ||
       handshake(session, false, deadline) || SSL_get_verify_result(session) != X509_V_OK)
   {
      goto done;
   }

   pgmoneta_write_uint32(header + 8, sizeof(request) - 1);
   if (transfer(session, true, header, sizeof(header), deadline) ||
       transfer(session, true, request, sizeof(request) - 1, deadline) ||
       transfer(session, false, header, sizeof(header), deadline) ||
       memcmp(header, cluster_magic, sizeof(cluster_magic)) != 0 ||
       pgmoneta_read_uint16(header + 4) != CLUSTER_PROTOCOL_VERSION ||
       header[6] != CLUSTER_GET_SERVERS || header[7] != CLUSTER_RESPONSE)
   {
      goto done;
   }

   size = pgmoneta_read_uint32(header + 8);
   if (size == 0 || size > CLUSTER_MAX_PAYLOAD)
   {
      goto done;
   }
   payload = malloc(size + 1);
   if (payload == NULL || transfer(session, false, payload, size, deadline) ||
       memchr(payload, '\0', size) != NULL)
   {
      goto done;
   }
   payload[size] = '\0';
   if (pgmoneta_json_parse_string(payload, &response) || response->type != JSONItem ||
       pgmoneta_json_contains_key(response, "Error"))
   {
      goto done;
   }
   identity = get_string(response, "Id");
   servers = (struct json*)pgmoneta_json_get_typed(response, "Servers", &type);
   if (identity == NULL || strcasecmp(identity, peer->identity) != 0 || type != ValueJSON ||
       servers == NULL || (servers->type != JSONArray && servers->type != JSONUnknown))
   {
      goto done;
   }
   if (servers->type == JSONArray)
   {
      if (pgmoneta_json_iterator_create(servers, &iterator))
      {
         goto done;
      }

      while (pgmoneta_json_iterator_next(iterator))
      {
         const char* name;
         size_t length;
         if (received == NUMBER_OF_SERVERS || iterator->value->type != ValueString)
         {
            goto done;
         }
         name = (const char*)pgmoneta_value_data(iterator->value);
         length = strlen(name);
         if (length == 0 || length >= sizeof(scopes[received].name) ||
             strchr(name, '/') != NULL || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
         {
            goto done;
         }
         scopes[received].owner = peer->identity;
         memcpy(scopes[received].name, name, length + 1);
         received++;
      }
   }
   *count = received;
   status = 0;

done:
   pgmoneta_json_iterator_destroy(iterator);
   pgmoneta_json_destroy(response);
   free(payload);
   SSL_free(session);
   if (fd >= 0)
   {
      close(fd);
   }
   return status;
}

int
pgmoneta_clustering_discover(void)
{
   struct main_configuration* config = (struct main_configuration*)shmem;
   struct advertised_scope* scopes = NULL;
   SSL_CTX* context = NULL;
   size_t count = 0;
   bool failure = false;

   if (create_tls_context(config, false, &context))
   {
      return 1;
   }

   scopes = calloc((CLUSTERING_MAX_PEERS + 1) * NUMBER_OF_SERVERS, sizeof(struct advertised_scope));
   if (scopes == NULL)
   {
      SSL_CTX_free(context);
      return 1;
   }
   for (int i = 0; i < config->common.number_of_servers; i++)
   {
      struct server* server = &config->common.servers[i];
      if (server->cluster_enabled)
      {
         scopes[count].owner = config->cluster.identity;
         memcpy(scopes[count].name, server->name, sizeof(scopes[count].name));
         count++;
      }
   }

   for (int i = 0; i < config->cluster.number_of_peers; i++)
   {
      struct clustering_peer* peer = &config->cluster.peers[i];
      size_t discovered;
      if (read_peer_scopes(context, peer, scopes + count, &discovered))
      {
         pgmoneta_log_debug("Could not discover server scopes from cluster peer %s", peer->identity);
         failure = true;
         continue;
      }
      pgmoneta_log_debug("Cluster peer %s advertises %zu server scopes", peer->identity, discovered);
      count += discovered;
   }
   for (size_t i = 0; i < count; i++)
   {
      for (size_t j = 0; j < i; j++)
      {
         if (strcmp(scopes[i].name, scopes[j].name) == 0)
         {
            pgmoneta_log_warn("Conflicting advertisements for server %s from %s and %s",
                              scopes[i].name, scopes[i].owner, scopes[j].owner);
            failure = true;
            break;
         }
      }
   }
   free(scopes);
   SSL_CTX_free(context);
   return failure ? 1 : 0;
}
