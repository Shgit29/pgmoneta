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
#include <clustering.h>
#include <pgmoneta.h>

/* system */
#include <arpa/inet.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>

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
