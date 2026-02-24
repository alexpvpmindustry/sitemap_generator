see read me in sup.sg repo

https://github.com/alexpvpmindustry/landingpage_sup_sg

also, to update

- ssh inside `clawbot`
- navigate to `seo-crawler`
- run

``` 
go build -o crawler main8912v5.go
sudo systemctl restart sitemap
```


to update nginx:

```
sudo vim /etc/nginx/sites-available/sitemap-api
sudo systemctl reload nginx
```