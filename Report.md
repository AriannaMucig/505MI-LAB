# Web SQL Injection 

This report documents the activities completed for the **SEEDLabs SQL Injection** lab and the **OWASP Juice Shop** SQLi challenge related to extracting data.

## 1. SEEDLabs - SQL Injection Attack Lab

### Tools & Environment
* SEEDLabs SQL Injection (www-10.9.0.5, mysql-10.9.0.6) running from Docker image
* Docker version 29.8.2
* BURP Suite Proxy v2026.12.4

To access a service running inside a container it is used port publishing, which maps a container port to a port on the host, modifying the `docker-compose.yml` file and the `/etc/hosts` file by adding the following record : `127.0.0.1 www.seed-server.com`.

### LAB Task

** Task 1: Get Familiar with SQL Statement**

In order to interact with the SQL database, get a shell on the MySQL container and use the mysql program with username `root` and password `dees`.

``` 
$ docker ps
CONTAINER ID   IMAGE                   COMMAND                  CREATED          STATUS          PORTS                  NAMES
85a666b5ff46   seed-image-mysql-sqli   "docker-entrypoint.s…"   57 seconds ago   Up 56 seconds   3306/tcp, 33060/tcp    mysql-10.9.0.6
299537740b67   seed-image-www-sqli     "/bin/sh -c 'service…"   57 seconds ago   Up 56 seconds   127.0.0.1:80->80/tcp   www-10.9.0.5

$ docker exec -it 85 /bin/bash
root@85a666b5ff46:/# mysql -u root -pdees
```

After login it is possible to show all the database. `sqllab_users` contains the table `credential` that stores the personal information of every employee. 


``` sql
$ show databases;
+--------------------+
| Database           |
+--------------------+
| information_schema |
| mysql              |
| performance_schema |
| sqllab_users       |
| sys                |
+--------------------+

$ use sqllab_users;
Database changed

$ show tables;
+------------------------+
| Tables_in_sqllab_users |
+------------------------+
| credential             |
+------------------------+

$ select * from credential;
+----+-------+-------+--------+-------+----------+-------------+---------+-------+----------+------------------------------------------+
| ID | Name  | EID   | Salary | birth | SSN      | PhoneNumber | Address | Email | NickName | Password                                 |
+----+-------+-------+--------+-------+----------+-------------+---------+-------+----------+------------------------------------------+
|  1 | Alice | 10000 |  20000 | 9/20  | 10211002 |             |         |       |          | fdbe918bdae83000aa54747fc95fe0470fff4976 |
|  2 | Boby  | 20000 |  30000 | 4/20  | 10213352 |             |         |       |          | b78ed97677c161c1c82c142906674ad15242b2d4 |
|  3 | Ryan  | 30000 |  50000 | 4/10  | 98993524 |             |         |       |          | a3c50276cb120637cca669eb38fb9928b017e9ef |
|  4 | Samy  | 40000 |  90000 | 1/11  | 32193525 |             |         |       |          | 995b8b8c183f349b3cab0ae7fccd39133508d2af |
|  5 | Ted   | 50000 | 110000 | 11/3  | 32111111 |             |         |       |          | 99343bff28a7bb51cb6f22cb20a618701a2c2f58 |
|  6 | Admin | 99999 | 400000 | 3/5   | 43254314 |             |         |       |          | a5bdf35a1df4ea895905f6f6618e83951a6effc0 |
+----+-------+-------+--------+-------+----------+-------------+---------+-------+----------+------------------------------------------+

```

**Task 2: SQL Injection Attack on SELECT Statement**

Using the Browser integrated in BURP Suite navigate to `www.seed-server.com` to use the login page.

![alt text](image.png)

A classic SQL injection technique uses the clause commenting to bypassing authentication.

Typing `admin' -- ` in the username field and nothing in the password field, it is possible to login as the administator.

> Admin is used as administrator username because it is stored in the table inspect before. Whitout this advise a list of possible administrator usernames shall been tryed.

The same task is achieved form the command line:

`curl 'www.seed-server.com/unsafe_home.php?username=admin%27+--+&Password= '`




## 5. Root Causes, Limitations & Takeaways
Closing synthesis of why the vulnerability exists, experimental constraints, and practical engineering lessons[cite: 1, 2].

### 5.1 Root Causes & Limitations
Dynamic query construction from untrusted input, lack of prepared-statement boundaries, and lab constraints (controlled environment, absence of WAF or full production hardening)[cite: 1, 2].

### 5.2 Key Takeaways
Actionable takeaways on prepared statements, least-privilege database accounts, and defense regression testing[cite: 1, 2].

## 6. References
Bulleted list of the SEEDLabs SQL Injection manual, course slides, and any external walkthroughs or documentation cited[cite: 1, 2].